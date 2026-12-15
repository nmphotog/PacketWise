import Foundation
import Darwin
import PacketCore

public enum TraceMode: String, CaseIterable, Sendable, Identifiable {
    case icmp = "ICMP", udp = "UDP", tcp = "TCP"
    public var id: Self { self }
}

public struct TraceOptions: Sendable, Equatable {
    public var mode: TraceMode = .icmp
    /// TCP destination port (SYN to a port the path should allow, e.g. 443).
    public var tcpPort: UInt16 = 443
    /// UDP probes go to base, base+1, … (classic traceroute: 33434 up).
    public var udpBasePort: UInt16 = 33434
    public var firstHop = 1
    public var maxHops = 30
    public var probesPerHop = 3
    public var timeout: Duration = .seconds(1)
    public init() {}
}

public enum TraceProbe: Sendable, Equatable {
    /// A router said Time Exceeded.
    case router(address: String, rttMs: Double)
    /// The target answered: echo reply, port unreachable, SYN-ACK or RST.
    case destination(address: String, rttMs: Double, detail: String)
    /// Another ICMP unreachable (filtered, no route…). The trace stops here.
    case unreachable(address: String, rttMs: Double, code: UInt8)
    case timeout

    public var address: String? {
        switch self {
        case .router(let a, _), .destination(let a, _, _), .unreachable(let a, _, _): a
        case .timeout: nil
        }
    }
    public var rttMs: Double? {
        switch self {
        case .router(_, let r), .destination(_, let r, _), .unreachable(_, let r, _): r
        case .timeout: nil
        }
    }
}

public struct TraceHop: Sendable, Identifiable, Equatable {
    public let ttl: Int
    public let probes: [TraceProbe]
    public var id: Int { ttl }

    /// Distinct answering addresses in order (more than one means load-balanced paths).
    public var addresses: [String] {
        var seen = Set<String>()
        return probes.compactMap(\.address).filter { seen.insert($0).inserted }
    }
    public var reachedDestination: Bool { probes.contains { if case .destination = $0 { true } else { false } } }
    public var hitUnreachable: Bool { probes.contains { if case .unreachable = $0 { true } else { false } } }
    public var destinationDetail: String? {
        for p in probes { if case let .destination(_, _, d) = p { return d } }
        return nil
    }
}

public enum TraceEvent: Sendable, Equatable {
    case resolved(String)
    case hop(TraceHop)
}

/// Traceroute without raw sockets. Probes go out with a rising TTL from an ICMP datagram socket
/// (ICMP mode), a connected UDP socket (UDP mode) or a non-blocking TCP connect (TCP mode). One
/// ICMP listener catches Time Exceeded and Unreachable and matches each to its probe by the quoted
/// header: echo sequence, UDP destination port, or TCP source port. Every probe goes through the Courier.
public enum Traceroute {

    public static func run(host: String, options: TraceOptions, run: UUID = UUID()) -> AsyncThrowingStream<TraceEvent, Error> {
        self.run(host: host, options: options, run: run, courier: .shared)
    }

    /// Tests pass their own Courier to control pacing.
    static func run(host: String, options: TraceOptions, run: UUID, courier: Courier) -> AsyncThrowingStream<TraceEvent, Error> {
        AsyncThrowingStream { continuation in
            let task = Task {
                do {
                    let target = try await ICMPPing.resolveIPv4(host)
                    continuation.yield(.resolved(target))
                    try await trace(target, options: options, run: run, courier: courier) { continuation.yield(.hop($0)) }
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }

    private static func trace(_ target: String, options requested: TraceOptions, run: UUID, courier: Courier,
                              emit: (TraceHop) -> Void) async throws {
        let options = udpPortsFit(requested)
        guard let targetValue = IPv4Address.parse(target) else { throw PingError.cannotResolve(target) }
        let listener = try ICMPSocket(ttl: nil, dontFragment: false)
        let book = TraceBook(target: target, targetValue: targetValue)
        let receiver = Task.detached(priority: .userInitiated) {
            listener.receiveLoop(until: { book.isStopped }) { m, from, at in book.record(m, from: from, at: at) }
        }
        defer { book.stop() }

        var counter = 0
        let clock = ContinuousClock()
        do {
            for ttl in max(1, options.firstHop)...max(options.firstHop, options.maxHops) {
                try Task.checkCancellation()
                var keys: [ProbeKey] = []
                for _ in 0..<max(1, options.probesPerHop) {
                    counter += 1
                    let n = counter
                    let probe: (ProbeKey, Int32?)? = try await courier.send(
                        ActivityEntry(proto: options.mode == .icmp ? .icmp : (options.mode == .udp ? .udp : .tcp),
                                      destination: target,
                                      port: options.mode == .tcp ? options.tcpPort : (options.mode == .udp ? options.udpBasePort &+ UInt16(truncatingIfNeeded: n - 1) : nil),
                                      note: "trace ttl \(ttl)"), run: run) {
                        sendProbe(n, ttl: ttl, to: target, options: options, listener: listener, book: book, at: clock.now)
                    }
                    guard let probe else { continue }
                    keys.append(probe.0)
                    // Each UDP/TCP probe socket gets its own watcher from the moment it's sent, so its
                    // answer is timed when it arrives, not when we get round to looking.
                    if let fd = probe.1 { watch(fd, key: probe.0, mode: options.mode, timeout: options.timeout, book: book) }
                }

                // Wait for answers: the listener records ICMP; the watchers record SYN-ACK, RST and port unreachable.
                let deadline = clock.now + options.timeout
                while clock.now < deadline {
                    if keys.allSatisfy({ book.outcome($0) != nil }) { break }
                    try await Task.sleep(for: .milliseconds(10))
                }

                let hop = TraceHop(ttl: ttl, probes: keys.map { book.outcome($0) ?? .timeout })
                emit(hop)
                if hop.reachedDestination || hop.hitUnreachable { break }
            }
        } catch {
            book.stop()
            await receiver.value
            throw error
        }
        book.stop()
        await receiver.value
    }

    /// UDP probes use base, base+1, …: lower the base if the last one would pass 65535 and wrap.
    static func udpPortsFit(_ o: TraceOptions) -> TraceOptions {
        let probes = (max(o.firstHop, o.maxHops) - max(1, o.firstHop) + 1) * max(1, o.probesPerHop)
        var fixed = o
        if Int(o.udpBasePort) + probes - 1 > 65_535 { fixed.udpBasePort = UInt16(max(1, 65_536 - probes)) }
        return fixed
    }

    /// Sends one probe; returns its key and, for UDP and TCP, the socket to watch.
    private static func sendProbe(_ n: Int, ttl: Int, to target: String, options: TraceOptions,
                                  listener: ICMPSocket, book: TraceBook, at: ContinuousClock.Instant) -> (ProbeKey, Int32?)? {
        switch options.mode {
        case .icmp:
            let seq = UInt16(truncatingIfNeeded: n)
            listener.setTTL(ttl)
            book.markSent(.icmp(seq), at: at)
            listener.sendEcho(sequence: seq, to: target, payloadSize: 32)
            return (.icmp(seq), nil)

        case .udp:
            let port = options.udpBasePort &+ UInt16(truncatingIfNeeded: n - 1)
            guard let address = SocketAddress(target, port: port) else { return nil }
            let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
            guard fd >= 0 else { return nil }
            setTTL(fd, ttl)
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
            guard address.connect(fd) == 0 else { close(fd); return nil }
            let payload = [UInt8](repeating: 0x50, count: 32)
            book.markSent(.udp(port), at: at)
            _ = payload.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
            return (.udp(port), fd)

        case .tcp:
            guard let address = SocketAddress(target, port: options.tcpPort) else { return nil }
            let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
            guard fd >= 0 else { return nil }
            setTTL(fd, ttl)
            var linger = Darwin.linger(l_onoff: 1, l_linger: 0)   // close with RST, no lingering half-open state
            setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, socklen_t(MemoryLayout<Darwin.linger>.size))
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
            book.markPending(at: at)
            let rc = address.connect(fd)
            guard rc == 0 || errno == EINPROGRESS, let src = localPort(fd) else { close(fd); return nil }
            book.markSent(.tcp(src), at: at)
            return (.tcp(src), fd)
        }
    }

    /// Blocks on the probe's socket in the background until it answers or times out, records the
    /// answer at the moment it arrives, then closes the socket.
    private static func watch(_ fd: Int32, key: ProbeKey, mode: TraceMode, timeout: Duration, book: TraceBook) {
        DispatchQueue.global(qos: .userInitiated).async {
            let clock = ContinuousClock()
            let end = clock.now + timeout
            while clock.now < end, book.outcome(key) == nil, !book.isStopped {
                var pfd = pollfd(fd: fd, events: Int16(mode == .tcp ? POLLOUT : POLLIN), revents: 0)
                let ready = poll(&pfd, 1, min(50, (end - clock.now).pollMilliseconds))
                guard ready > 0 else { continue }
                check(fd, key: key, mode: mode, book: book, at: clock.now)
                if mode == .tcp { break }   // writable means the connect finished, one way or another
            }
            close(fd)
        }
    }

    /// The probe's own socket: TCP connected (SYN-ACK) or refused (RST); UDP port unreachable.
    private static func check(_ fd: Int32, key: ProbeKey, mode: TraceMode, book: TraceBook, at: ContinuousClock.Instant) {
        guard book.outcome(key) == nil else { return }
        switch mode {
        case .icmp: return
        case .udp:
            var b: UInt8 = 0
            if recv(fd, &b, 1, MSG_DONTWAIT) < 0, errno == ECONNREFUSED {
                usleep(30_000)   // an ICMP reject is recorded by the listener; prefer its detail
                book.resolve(key, at: at) { .destination(address: book.target, rttMs: $0, detail: "port unreachable") }
            }
        case .tcp:
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard poll(&pfd, 1, 0) > 0 else { return }
            var err: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
            if err == 0 {
                book.resolve(key, at: at) { .destination(address: book.target, rttMs: $0, detail: "SYN-ACK (open)") }
            } else if err == ECONNREFUSED {
                // iOS reports a firewall's ICMP reject as "refused" too. The listener records the
                // ICMP with its code; wait a moment so it wins, and only call it RST if it doesn't.
                usleep(30_000)
                book.resolve(key, at: at) { .destination(address: book.target, rttMs: $0, detail: "RST (closed)") }
            }
            // EHOSTUNREACH etc.: a router answered; the ICMP listener has its address.
        }
    }

    private static func setTTL(_ fd: Int32, _ ttl: Int) {
        var t = Int32(ttl)
        setsockopt(fd, IPPROTO_IP, IP_TTL, &t, socklen_t(MemoryLayout<Int32>.size))
    }

    private static func localPort(_ fd: Int32) -> UInt16? {
        var sin = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let rc = withUnsafeMutablePointer(to: &sin) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
        let port = UInt16(bigEndian: sin.sin_port)
        return rc == 0 && port != 0 ? port : nil
    }

}

enum ProbeKey: Hashable, Sendable {
    case icmp(UInt16)
    case udp(UInt16)
    case tcp(UInt16)
}

/// Shared between the probing task and the ICMP listener thread.
final class TraceBook: @unchecked Sendable {
    let target: String
    private let targetValue: UInt32
    private let lock = NSLock()
    private var sent: [ProbeKey: ContinuousClock.Instant] = [:]
    private var outcomes: [ProbeKey: TraceProbe] = [:]
    private var pendingTCPSend: ContinuousClock.Instant?
    private var stopped = false

    init(target: String, targetValue: UInt32) { self.target = target; self.targetValue = targetValue }

    var isStopped: Bool { lock.withLock { stopped } }
    func stop() { lock.withLock { stopped = true } }

    func markSent(_ key: ProbeKey, at: ContinuousClock.Instant) {
        lock.withLock { sent[key] = pendingTCPSend ?? at; pendingTCPSend = nil }
    }
    /// TCP's source port is known only after connect() starts; keep the send time until then.
    func markPending(at: ContinuousClock.Instant) { lock.withLock { pendingTCPSend = at } }

    func outcome(_ key: ProbeKey) -> TraceProbe? { lock.withLock { outcomes[key] } }

    func resolve(_ key: ProbeKey, at: ContinuousClock.Instant, _ make: (Double) -> TraceProbe) {
        lock.withLock {
            guard outcomes[key] == nil, let s = sent[key] else { return }
            outcomes[key] = make((at - s).inMilliseconds)
        }
    }

    func record(_ m: ICMPCodec.Message, from: String, at: ContinuousClock.Instant) {
        let key: ProbeKey
        if m.type == ICMPCodec.echoReply {
            guard from == target else { return }
            key = .icmp(m.sequence)
            resolve(key, at: at) { .destination(address: from, rttMs: $0, detail: "echo reply") }
            return
        }
        guard m.type == ICMPCodec.timeExceeded || m.type == ICMPCodec.unreachable else { return }
        if let dst = m.embeddedDestination, dst != targetValue { return }   // someone else's probe
        switch m.embeddedProtocol {
        case 1?: guard let s = m.embeddedSequence else { return }; key = .icmp(s)
        case 17?: guard let p = m.embeddedDestinationPort else { return }; key = .udp(p)
        case 6?: guard let p = m.embeddedSourcePort else { return }; key = .tcp(p)
        default: return
        }
        if m.type == ICMPCodec.timeExceeded {
            resolve(key, at: at) { .router(address: from, rttMs: $0) }
        } else if m.code == 3 && from == target {
            resolve(key, at: at) { .destination(address: from, rttMs: $0, detail: "port unreachable") }
        } else {
            resolve(key, at: at) { .unreachable(address: from, rttMs: $0, code: m.code) }
        }
    }
}

extension ICMPSocket {
    func setTTL(_ ttl: Int) {
        var t = Int32(ttl)
        setsockopt(fd, IPPROTO_IP, IP_TTL, &t, socklen_t(MemoryLayout<Int32>.size))
    }
}
