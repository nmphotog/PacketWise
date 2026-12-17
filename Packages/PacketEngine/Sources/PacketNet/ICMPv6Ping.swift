import Foundation
import Darwin
import PacketCore

/// Anything that can send one echo request and wait for its answer: the IPv4 and IPv6 ICMP sockets.
protocol EchoSocket: Sendable {
    func echo(sequence: Int, to address: String, payloadSize: Int, timeout: Duration) async -> PingReply
}

extension ICMPSocket: EchoSocket {}

/// One ICMPv6 datagram socket (no raw sockets, as with IPv4); blocking calls run on its own queue.
final class ICMPv6Socket: EchoSocket, @unchecked Sendable {
    let fd: Int32
    private let queue = DispatchQueue(label: "packetwise.icmpv6")
    let identifier = UInt16(truncatingIfNeeded: getpid())

    init(hopLimit: Int? = nil, interface: String? = nil) throws {
        fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)
        guard fd >= 0 else { throw PingError.socket(String(cString: strerror(errno))) }
        if var h = hopLimit.map(Int32.init) {
            setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &h, socklen_t(MemoryLayout<Int32>.size))
        }
        if let interface {
            var index = if_nametoindex(interface)
            if index != 0 { setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size)) }
        }
    }

    deinit { close(fd) }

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
        guard let to = SocketAddress(address, port: 0), to.family == AF_INET6 else { return fail("bad address") }
        let target = IPv6Text.parse(address.split(separator: "%").first.map(String.init) ?? address)
        let packet = ICMPv6Codec.makeEchoRequest(identifier: identifier, sequence: seq, payloadSize: payloadSize)
        let clock = ContinuousClock()
        let start = clock.now
        if to.send(fd, packet) < 0 { return fail(String(cString: strerror(errno))) }

        let deadline = start + timeout
        var buf = [UInt8](repeating: 0, count: 65_535)
        while clock.now < deadline {
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&pfd, 1, max(1, (deadline - clock.now).pollMilliseconds)) > 0 else { break }
            var from = sockaddr_storage()
            var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let n = withUnsafeMutablePointer(to: &from) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &len) }
            }
            guard n > 0, let m = ICMPv6Codec.parse(Array(buf.prefix(n))) else { continue }
            let fromText = SocketAddress.text(from)
            // Only our own echo: the reply from the target, or an error quoting a request we sent to it.
            if m.type == ICMPv6Codec.echoReply, m.sequence == seq, to.isSource(from) {
                return PingReply(sequence: sequence, rttMs: (clock.now - start).inMilliseconds, ttl: nil, from: fromText, problem: nil)
            }
            if m.isError, m.embeddedSequence == seq, m.embeddedDestination == nil || m.embeddedDestination == target {
                switch m.type {
                case ICMPv6Codec.timeExceeded: return fail("hop limit exceeded", from: fromText)
                case ICMPv6Codec.packetTooBig: return fail("packet too big (MTU \(m.mtu ?? 0))", from: fromText)
                default: return fail("unreachable (code \(m.code))", from: fromText)
                }
            }
        }
        return fail("timeout")
    }
}
