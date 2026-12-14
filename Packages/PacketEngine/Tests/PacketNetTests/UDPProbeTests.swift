import Foundation
import Darwin
import Testing
@testable import PacketNet

/// A closed loopback port answers with ICMP port unreachable → `.unreachable`.
@Test func closedPortIsUnreachable() async throws {
    let r = await UDPProbe.probe(host: "127.0.0.1", port: try freeUDPPort(), timeout: .seconds(1))
    #expect(r.outcome == .unreachable && r.isAlive && r.rtt != nil)
}

/// A listener that replies → `.answered`.
@Test func listenerThatRepliesIsAnswered() async throws {
    let (fd, port) = try boundUDP()
    defer { close(fd) }
    DispatchQueue.global().async {
        var buf = [UInt8](repeating: 0, count: 64)
        var from = sockaddr_storage()
        var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let n = withUnsafeMutablePointer(to: &from) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &len) }
        }
        guard n > 0 else { return }
        _ = withUnsafePointer(to: &from) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, buf, n, 0, $0, len) }
        }
    }
    let r = await UDPProbe.probe(host: "127.0.0.1", port: port, timeout: .seconds(1))
    #expect(r.outcome == .answered && r.isAlive)
}

/// A listener that stays quiet → `.silent` (what a firewall DROP looks like).
@Test func quietListenerIsSilent() async throws {
    let (fd, port) = try boundUDP()
    defer { close(fd) }
    let r = await UDPProbe.probe(host: "127.0.0.1", port: port, timeout: .milliseconds(300))
    #expect(r.outcome == .silent && !r.isAlive)
}

@Test func badAddressIsError() async {
    let r = await UDPProbe.probe(host: "not-an-ip", timeout: .milliseconds(100))
    #expect(r.outcome == .error && r.errorCode == EINVAL)
}

private func boundUDP() throws -> (Int32, UInt16) {
    let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    var sin = sockaddr_in()
    sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    sin.sin_family = sa_family_t(AF_INET)
    sin.sin_addr.s_addr = inet_addr("127.0.0.1")
    let ok = withUnsafePointer(to: &sin) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    #expect(ok == 0)
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &sin) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
    }
    return (fd, UInt16(bigEndian: sin.sin_port))
}

private func freeUDPPort() throws -> UInt16 {
    let (fd, port) = try boundUDP()
    close(fd)
    return port
}
