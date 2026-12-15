import Foundation
import PacketCore
import Darwin

public enum UDPProbeOutcome: String, Sendable, Equatable {
    case unreachable   // ICMP port unreachable came back: the host is there, the port is closed
    case answered      // a datagram came back: something is listening
    case silent        // nothing before the timeout (dropped, filtered, or no host)
    case error         // the network reported another error (host or net unreachable, etc.)
}

public struct UDPProbeResult: Sendable, Equatable {
    public let outcome: UDPProbeOutcome
    public let rtt: Duration?
    /// errno for `.error`, so tests can show exactly what the stack said.
    public let errorCode: Int32?
    public var isAlive: Bool { outcome == .unreachable || outcome == .answered }
}

/// One UDP datagram to one port, the classic Unix/Cisco traceroute way: send to a port nothing
/// should listen on and wait for ICMP port unreachable. On a connected UDP socket that ICMP error
/// surfaces as ECONNREFUSED on recv (confirmed on iPhone in the feasibility spike).
/// Call it inside `Courier.send`.
public enum UDPProbe {
    /// First traceroute port (33434), the usual target for this probe.
    public static let defaultPort: UInt16 = 33434

    public static func probe(host: String, port: UInt16 = defaultPort, timeout: Duration, interface: String? = nil) async -> UDPProbeResult {
        await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                cont.resume(returning: run(host, port, timeout, interface))
            }
        }
    }

    private static func run(_ host: String, _ port: UInt16, _ timeout: Duration, _ interface: String?) -> UDPProbeResult {
        guard let address = SocketAddress(host, port: port) else {
            return UDPProbeResult(outcome: .error, rtt: nil, errorCode: EINVAL)
        }
        let fd = socket(address.family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return UDPProbeResult(outcome: .error, rtt: nil, errorCode: errno) }
        defer { close(fd) }
        if let interface { ICMPSocket.bind(fd, to: interface) }
        guard address.connect(fd) == 0 else { return UDPProbeResult(outcome: .error, rtt: nil, errorCode: errno) }

        let clock = ContinuousClock()
        let start = clock.now
        let payload: [UInt8] = Array("PacketWise probe".utf8)
        let sent = payload.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        if sent < 0 { return classify(errno, start, clock) }

        let ms = timeout.pollMilliseconds
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let ready = poll(&pfd, 1, ms)
        if ready <= 0 { return UDPProbeResult(outcome: .silent, rtt: nil, errorCode: nil) }

        var buf = [UInt8](repeating: 0, count: 512)
        let n = recv(fd, &buf, buf.count, 0)
        if n >= 0 { return UDPProbeResult(outcome: .answered, rtt: clock.now - start, errorCode: nil) }
        return classify(errno, start, clock)
    }

    private static func classify(_ code: Int32, _ start: ContinuousClock.Instant, _ clock: ContinuousClock) -> UDPProbeResult {
        if code == ECONNREFUSED { return UDPProbeResult(outcome: .unreachable, rtt: clock.now - start, errorCode: nil) }
        return UDPProbeResult(outcome: .error, rtt: nil, errorCode: code)
    }
}
