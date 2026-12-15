import Foundation
import Darwin
import PacketCore

/// Finding hosts that ignore ping. iOS can't read the ARP table, so after the ICMP sweep, silent
/// addresses get follow-up probes: TCP (a port that accepts or resets) and/or UDP to 33434
/// (ICMP port unreachable). Every probe goes through the Courier.
public enum Discovery {
    public static let ports: [UInt16] = [80, 443, 22, 445, 139, 548, 62078, 5000, 7000, 8080]
    public static let timeout: Duration = .seconds(1)
    /// Silent addresses checked at once; each may hold several Courier permits.
    public static let concurrentHosts = 16

    public enum Method: String, Sendable { case tcp = "TCP", udp = "UDP", bonjour = "Bonjour" }

    /// Which follow-up probes run on addresses that ignored ping.
    public struct Options: Sendable, Equatable {
        public var tcp: Bool
        public var udp: Bool
        public init(tcp: Bool = true, udp: Bool = false) { self.tcp = tcp; self.udp = udp }
        public var any: Bool { tcp || udp }
        public var label: String {
            switch (tcp, udp) {
            case (true, true): "TCP + UDP"
            case (true, false): "TCP"
            case (false, true): "UDP"
            case (false, false): "none"
            }
        }
    }

    public struct Hit: Sendable, Equatable {
        public let rttMs: Double
        public let method: Method
    }

    /// The first answer from any enabled probe, or nil if nothing answered. The first answer
    /// cancels the rest, so queued probes for that host are never sent.
    public static func probe(_ ip: String, options: Options, run: UUID,
                             ports: [UInt16] = Discovery.ports, timeout: Duration = Discovery.timeout,
                             interface: String? = nil) async -> Hit? {
        await withTaskGroup(of: Hit?.self) { group in
            if options.udp {
                group.addTask {
                    let r = try? await Courier.shared.send(ActivityEntry(proto: .udp, destination: ip, port: UDPProbe.defaultPort), run: run) {
                        await UDPProbe.probe(host: ip, timeout: timeout, interface: interface)
                    }
                    guard let r, r.isAlive, let rtt = r.rtt else { return nil }
                    return Hit(rttMs: rtt.inMilliseconds, method: .udp)
                }
            }
            if options.tcp {
                for port in ports {
                    group.addTask {
                        let r = try? await Courier.shared.send(ActivityEntry(proto: .tcp, destination: ip, port: port), run: run) {
                            await TCPProbe.connect(host: ip, port: port, timeout: timeout, localOnly: interface != nil)
                        }
                        guard let r, r.isAlive, let rtt = r.rtt else { return nil }
                        return Hit(rttMs: rtt.inMilliseconds, method: .tcp)
                    }
                }
            }
            for await hit in group {
                if let hit { group.cancelAll(); return hit }
            }
            return nil
        }
    }

    /// Probes each address, `concurrentHosts` at a time, and reports every result as it lands.
    /// Cancelling the consuming task stops new hosts from starting.
    public static func checkSilent(_ targets: [UInt32], options: Options, run: UUID,
                                   ports: [UInt16] = Discovery.ports,
                                   timeout: Duration = Discovery.timeout, interface: String? = nil) -> AsyncStream<(UInt32, Hit?)> {
        AsyncStream { continuation in
            let task = Task {
                await withTaskGroup(of: (UInt32, Hit?).self) { group in
                    var it = targets.makeIterator()
                    for _ in 0..<concurrentHosts {
                        guard let t = it.next() else { break }
                        group.addTask { (t, await probe(IPv4.string(t), options: options, run: run, ports: ports, timeout: timeout, interface: interface)) }
                    }
                    while let result = await group.next() {
                        continuation.yield(result)
                        if Task.isCancelled { continue }   // drain without adding more work
                        if let t = it.next() {
                            group.addTask { (t, await probe(IPv4.string(t), options: options, run: run, ports: ports, timeout: timeout, interface: interface)) }
                        }
                    }
                }
                continuation.finish()
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }
}

/// Reverse DNS (PTR via the system resolver). getnameinfo blocks, so lookups run on GCD threads,
/// at most `concurrent` at a time, never on Swift's shared cooperative threads.
public enum ReverseDNS {
    public static let concurrent = 16

    public static func names(for addresses: [UInt32]) async -> [UInt32: String] {
        await withTaskGroup(of: (UInt32, String?).self) { group in
            var it = addresses.makeIterator()
            for _ in 0..<concurrent {
                guard let a = it.next() else { break }
                group.addTask { (a, await name(for: a)) }
            }
            var out: [UInt32: String] = [:]
            while let (a, n) = await group.next() {
                if let n { out[a] = n }
                if let next = it.next() { group.addTask { (next, await name(for: next)) } }
            }
            return out
        }
    }

    public static func name(for ip: UInt32) async -> String? {
        await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async { cont.resume(returning: lookup(ip)) }
        }
    }

    private static func lookup(_ ip: UInt32) -> String? {
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_addr.s_addr = ip.bigEndian
        var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let rc = withUnsafePointer(to: &sin) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getnameinfo($0, socklen_t(MemoryLayout<sockaddr_in>.size), &buf, socklen_t(buf.count), nil, 0, NI_NAMEREQD)
            }
        }
        guard rc == 0 else { return nil }
        let name = String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return UntrustedText.display(name.hasSuffix(".") ? String(name.dropLast()) : name)
    }
}
