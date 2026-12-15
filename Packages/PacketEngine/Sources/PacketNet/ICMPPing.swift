import Foundation
import Darwin
import PacketCore

public struct PingOptions: Sendable, Equatable {
    public var payloadSize = 56
    public var ttl: Int? = nil
    public var dontFragment = false
    public var interval: Duration = .seconds(1)
    public var timeout: Duration = .seconds(1)
    /// nil = keep going until stopped.
    public var count: Int? = nil

    public init() {}
}

public struct PingReply: Sendable, Identifiable, Equatable {
    public var id: Int { sequence }
    public let sequence: Int
    public let rttMs: Double?
    public let ttl: Int?
    /// IPv4 identification field of the reply, for spotting the sender's IP ID pattern.
    public var ipID: UInt16? = nil
    public let from: String?
    /// Set when no echo reply came back: "timeout", "TTL exceeded", "unreachable (code 3)", a send error…
    public let problem: String?
}

public enum PingError: Error, LocalizedError {
    case cannotResolve(String)
    case socket(String)
    public var errorDescription: String? {
        switch self {
        case .cannotResolve(let h): "Couldn't resolve \(h)"
        case .socket(let e): "Couldn't open an ICMP socket: \(e)"
        }
    }
}

/// ICMP echo over a datagram ICMP socket (no raw sockets, proven on device by the feasibility spike).
/// Every echo goes through the Courier, so it is rate-limited and logged.
public enum ICMPPing {

    public static func run(host: String, options: PingOptions, run: UUID = UUID()) -> AsyncThrowingStream<PingReply, Error> {
        AsyncThrowingStream { continuation in
            let task = Task {
                do {
                    let target = try await resolveIPv4(host)
                    let socket = try ICMPSocket(ttl: options.ttl, dontFragment: options.dontFragment)
                    var seq = 0
                    while options.count.map({ seq < $0 }) ?? true {
                        try Task.checkCancellation()
                        seq += 1
                        let started = ContinuousClock.now
                        let s = seq
                        let reply = try await Courier.shared.send(
                            ActivityEntry(proto: .icmp, destination: target, bytes: 8 + options.payloadSize), run: run) {
                            await socket.echo(sequence: s, to: target, payloadSize: options.payloadSize, timeout: options.timeout)
                        }
                        continuation.yield(reply)
                        if options.count.map({ seq >= $0 }) ?? false { break }
                        try await Task.sleep(until: started + options.interval, clock: .continuous)
                    }
                    continuation.finish()
                } catch is CancellationError {
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }

    /// An IPv4 literal is used as is; a name is resolved (A record) with getaddrinfo.
    static func resolveIPv4(_ host: String) async throws -> String {
        var probe = in_addr()
        if inet_pton(AF_INET, host, &probe) == 1 { return host }
        return try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                var hints = addrinfo()
                hints.ai_family = AF_INET
                hints.ai_socktype = SOCK_DGRAM
                var res: UnsafeMutablePointer<addrinfo>?
                guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else {
                    cont.resume(throwing: PingError.cannotResolve(host)); return
                }
                defer { freeaddrinfo(res) }
                var sin = first.pointee.ai_addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                inet_ntop(AF_INET, &sin.sin_addr, &text, socklen_t(text.count))
                cont.resume(returning: String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))
            }
        }
    }
}

/// One ICMP datagram socket; all blocking calls run on its own serial queue.
final class ICMPSocket: @unchecked Sendable {
    let fd: Int32
    private let queue = DispatchQueue(label: "packetwise.icmp")
    let identifier = UInt16(truncatingIfNeeded: getpid())

    init(ttl: Int?, dontFragment: Bool, interface: String? = nil) throws {
        fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        guard fd >= 0 else { throw PingError.socket(String(cString: strerror(errno))) }
        if let interface { Self.bind(fd, to: interface) }
        if var t = ttl.map(Int32.init) {
            setsockopt(fd, IPPROTO_IP, IP_TTL, &t, socklen_t(MemoryLayout<Int32>.size))
        }
        if dontFragment {
            var on: Int32 = 1
            setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &on, socklen_t(MemoryLayout<Int32>.size))
        }
    }

    deinit { close(fd) }

    /// Ties a socket to one interface (IP_BOUND_IF): if that interface goes away, sends fail
    /// instead of leaving by another route, such as cellular.
    static func bind(_ fd: Int32, to interface: String) {
        var index = if_nametoindex(interface)
        guard index != 0 else { return }
        setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size))
    }

    func echo(sequence: Int, to address: String, payloadSize: Int, timeout: Duration) async -> PingReply {
        await withCheckedContinuation { cont in
            queue.async { cont.resume(returning: self.blockingEcho(sequence, address, payloadSize, timeout)) }
        }
    }

    private func blockingEcho(_ sequence: Int, _ address: String, _ payloadSize: Int, _ timeout: Duration) -> PingReply {
        let seq = UInt16(truncatingIfNeeded: sequence)
        func fail(_ why: String, from: String? = nil) -> PingReply {
            PingReply(sequence: sequence, rttMs: nil, ttl: nil, from: from, problem: why)
        }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        guard inet_pton(AF_INET, address, &addr.sin_addr) == 1 else { return fail("bad address") }

        let packet = ICMPCodec.makeEchoRequest(identifier: identifier, sequence: seq, payloadSize: payloadSize)
        let clock = ContinuousClock()
        let start = clock.now
        let sent = packet.withUnsafeBytes { buf in
            withUnsafePointer(to: &addr) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, buf.baseAddress, buf.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        if sent < 0 { return fail(String(cString: strerror(errno))) }

        let deadline = start + timeout
        var buf = [UInt8](repeating: 0, count: 65_535)
        while clock.now < deadline {
            let left = deadline - clock.now
            let ms = max(1, left.pollMilliseconds)
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&pfd, 1, ms) > 0 else { break }
            var from = sockaddr_in()
            var fromLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &from) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &fromLen) }
            }
            guard n > 0, let m = ICMPCodec.parse(Array(buf.prefix(n))) else { continue }
            let fromText = Self.text(from.sin_addr)
            // Only our own echo counts: the reply must come from the target, and an error must quote a
            // datagram we sent to the target. Another tool pinging elsewhere can't be mistaken for an answer.
            if m.type == ICMPCodec.echoReply && m.sequence == seq && fromText == address {
                let rtt = clock.now - start
                let rttMs = rtt.inMilliseconds
                return PingReply(sequence: sequence, rttMs: rttMs, ttl: m.ipTTL, ipID: m.ipID, from: fromText, problem: nil)
            }
            if m.embeddedSequence == seq, m.embeddedDestination == nil || m.embeddedDestination == IPv4Address.parse(address) {
                if m.type == ICMPCodec.timeExceeded { return fail("TTL exceeded", from: fromText) }
                if m.type == ICMPCodec.unreachable { return fail("unreachable (code \(m.code))", from: fromText) }
            }
        }
        return fail("timeout")
    }

    static func text(_ a: in_addr) -> String {
        var a = a
        var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        inet_ntop(AF_INET, &a, &text, socklen_t(text.count))
        return String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}
