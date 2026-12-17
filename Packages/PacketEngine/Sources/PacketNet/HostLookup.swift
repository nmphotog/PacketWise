import Foundation
import Darwin
import PacketCore

public enum HostLookupError: Error, Equatable, LocalizedError {
    case notFound(String)
    /// The name exists, but only with IPv6 addresses; these tools check IPv4 for now.
    case ipv6Only(String)
    /// An IPv6 address typed in directly.
    case ipv6Address(String)

    public var errorDescription: String? {
        switch self {
        case .notFound(let h): "Couldn't find \(h). Check the name, or the network's DNS."
        case .ipv6Only(let h): "\(h) has only IPv6 addresses. PacketWise checks IPv4 for now."
        case .ipv6Address: "This tool works over IPv4 for now. Ping, Ports, DNS, Time, HTTP and TLS reach IPv6 addresses."
        }
    }
}

/// What a lookup found: the address as text, and which family it is.
public struct ResolvedHost: Sendable, Equatable {
    public let address: String
    public let isIPv6: Bool
}

/// One place that turns what the user typed into an address, and says why when it can't.
public enum HostLookup {
    /// For tools that reach IPv6 too: an IPv4 or IPv6 literal is used as is (brackets and a %zone
    /// allowed); a name resolves to IPv4 when it has one, else IPv6 (prefer IPv4, like most tools).
    public static func any(_ host: String) async throws -> ResolvedHost {
        var probe = in_addr()
        if inet_pton(AF_INET, host, &probe) == 1 { return ResolvedHost(address: host, isIPv6: false) }
        if let v6 = ipv6Literal(host) { return ResolvedHost(address: v6, isIPv6: true) }
        if let v4 = try await first(host, family: AF_INET) { return ResolvedHost(address: v4, isIPv6: false) }
        if let v6 = try await first(host, family: AF_INET6) { return ResolvedHost(address: v6, isIPv6: true) }
        throw HostLookupError.notFound(host)
    }

    /// "fe80::1%en0", "[2001:db8::1]" → the address without brackets, zone kept; nil when it isn't IPv6.
    static func ipv6Literal(_ host: String) -> String? {
        let bare = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
        var probe6 = in6_addr()
        let addr = bare.split(separator: "%", maxSplits: 1).first.map(String.init) ?? bare
        return inet_pton(AF_INET6, addr, &probe6) == 1 ? bare : nil
    }

    /// An IPv4 literal is used as is; a name is resolved (A record) with getaddrinfo.
    public static func ipv4(_ host: String) async throws -> String {
        var probe = in_addr()
        if inet_pton(AF_INET, host, &probe) == 1 { return host }
        var probe6 = in6_addr()
        let bare = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
        if inet_pton(AF_INET6, bare.split(separator: "%").first.map(String.init) ?? bare, &probe6) == 1 {
            throw HostLookupError.ipv6Address(host)
        }
        if let v4 = try await first(host, family: AF_INET) { return v4 }
        if try await first(host, family: AF_INET6) != nil { throw HostLookupError.ipv6Only(host) }
        throw HostLookupError.notFound(host)
    }

    /// The first address of one family, as text; nil if there is none. getaddrinfo blocks and can't be
    /// interrupted, so it runs on GCD; Stop doesn't wait for it: cancelling returns at once and the
    /// lookup's late answer is dropped.
    static func first(_ host: String, family: Int32) async throws -> String? {
        let gate = LookupGate()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<String?, Error>) in
                guard gate.arm(cont) else { return }
                DispatchQueue.global(qos: .userInitiated).async { gate.finish(.success(lookup(host, family))) }
            }
        } onCancel: {
            gate.finish(.failure(CancellationError()))
        }
    }

    static func lookup(_ host: String, _ family: Int32) -> String? {
        var hints = addrinfo()
        hints.ai_family = family
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return nil }
        defer { freeaddrinfo(res) }
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if family == AF_INET {
            var sin = first.pointee.ai_addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            inet_ntop(AF_INET, &sin.sin_addr, &text, socklen_t(text.count))
        } else {
            var sin6 = first.pointee.ai_addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
            inet_ntop(AF_INET6, &sin6.sin6_addr, &text, socklen_t(text.count))
        }
        return String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}

/// Resumes a lookup's continuation exactly once: with the answer, or with CancellationError on Stop.
final class LookupGate: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<String?, Error>?
    private var cancelled = false
    private var done = false

    /// Stores the continuation; if Stop already came, resumes it at once and returns false.
    func arm(_ c: CheckedContinuation<String?, Error>) -> Bool {
        let stopped: Bool = lock.withLock {
            if cancelled { done = true; return true }
            continuation = c
            return false
        }
        if stopped { c.resume(throwing: CancellationError()) }
        return !stopped
    }

    func finish(_ result: Result<String?, Error>) {
        let c: CheckedContinuation<String?, Error>? = lock.withLock {
            if case .failure = result { cancelled = true }
            guard !done, let c = continuation else { return nil }
            done = true
            continuation = nil
            return c
        }
        c?.resume(with: result)
    }
}

extension NetworkInterface {
    /// True when Wi-Fi or Ethernet is up with IPv6 but no IPv4: Discover has nothing to sweep.
    public static func ipv6OnlyLocal() -> Bool {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return false }
        defer { freeifaddrs(head) }
        var v4 = false, v6 = false
        var ptr = head
        while let p = ptr {
            let ifa = p.pointee
            ptr = ifa.ifa_next
            guard String(cString: ifa.ifa_name).hasPrefix("en"), let addr = ifa.ifa_addr,
                  Int32(ifa.ifa_flags) & IFF_UP != 0 else { continue }
            if addr.pointee.sa_family == sa_family_t(AF_INET) { v4 = true }
            if addr.pointee.sa_family == sa_family_t(AF_INET6) {
                let sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                let first = sin6.sin6_addr.__u6_addr.__u6_addr8.0
                let second = sin6.sin6_addr.__u6_addr.__u6_addr8.1
                if !(first == 0xFE && second & 0xC0 == 0x80) { v6 = true }   // ignore fe80::/10 link-local
            }
        }
        return v6 && !v4
    }
}
