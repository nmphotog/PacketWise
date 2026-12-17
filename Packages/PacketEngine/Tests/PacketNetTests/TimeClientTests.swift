import Foundation
import Darwin
import Testing
@testable import PacketNet
@testable import PacketCore

/// A one-shot NTP server on loopback whose clock runs `ahead` seconds fast.
private func fakeServer(ahead: Double) -> (UInt16, Task<Void, Never>) {
    let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    var a = sockaddr_in()
    a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); a.sin_family = sa_family_t(AF_INET)
    a.sin_addr.s_addr = inet_addr("127.0.0.1")
    _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
    let port = UInt16(bigEndian: a.sin_port)
    let task = Task.detached {
        var buf = [UInt8](repeating: 0, count: 48)
        var from = sockaddr_in(); var fl = socklen_t(MemoryLayout<sockaddr_in>.size)
        let n = withUnsafeMutablePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, 48, 0, $0, &fl) } }
        guard n == 48 else { close(fd); return }
        let t = TimeClient.now() + ahead
        var r = [UInt8](repeating: 0, count: 48)
        r[0] = 0x24; r[1] = 2; r[12...15] = [10, 0, 0, 1]
        r[24...31] = buf[40...47]
        NTP.put(t, into: &r, at: 32); NTP.put(t, into: &r, at: 40)
        _ = withUnsafePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, r, 48, 0, $0, fl) } }
        close(fd)
    }
    return (port, task)
}

@Test func timeQueryMeasuresAFastClockOnLoopback() async throws {
    let (port, server) = fakeServer(ahead: 4.8)
    let (reply, t4) = try await TimeClient.query("127.0.0.1", port: port)
    await server.value
    let m = NTP.measure(reply, received: t4)
    #expect(abs(m.offset - 4.8) < 0.05)
    #expect(m.delay < 0.05)
    #expect(reply.stratum == 2 && reply.referenceID == "10.0.0.1")
}

@Test func timeCheckVerdicts() {
    var c = TimeCheck(server: "x")
    #expect(c.verdict == .noAnswer)
    c.offsetMs = 12; #expect(c.verdict == .inStep)
    c.offsetMs = -4_800; #expect(c.verdict == .off)
    c.offsetMs = 400_000; #expect(c.verdict == .badlyOff)
}

@Test func wakeSendsThreeMagicPacketsToLoopback() async throws {
    let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    defer { close(fd) }
    var a = sockaddr_in()
    a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); a.sin_family = sa_family_t(AF_INET)
    a.sin_addr.s_addr = inet_addr("127.0.0.1")
    _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
    let mac: [UInt8] = [0x3C, 0x52, 0x82, 0x1A, 0x9F, 0x04]
    let run = UUID()
    let sent = try await WakeSender.send(mac: mac, to: "127.0.0.1", port: UInt16(bigEndian: a.sin_port), interface: nil, run: run)
    #expect(sent == 3)
    var buf = [UInt8](repeating: 0, count: 200)
    for _ in 0..<3 {
        let n = recv(fd, &buf, buf.count, MSG_DONTWAIT)
        #expect(n == 102 && Array(buf.prefix(102)) == WakeOnLAN.magicPacket(mac))
    }
    #expect(await Courier.shared.takeLog(for: run).count == 3)
}

@Test func timeQueryWorksOverIPv6Loopback() async throws {
    let fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)
    var a = sockaddr_in6()
    a.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size); a.sin6_family = sa_family_t(AF_INET6)
    a.sin6_addr = in6addr_loopback
    _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size)) } }
    var len = socklen_t(MemoryLayout<sockaddr_in6>.size)
    _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
    let port = UInt16(bigEndian: a.sin6_port)
    let server = Task.detached {
        var buf = [UInt8](repeating: 0, count: 48)
        var from = sockaddr_in6(); var fl = socklen_t(MemoryLayout<sockaddr_in6>.size)
        let n = withUnsafeMutablePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, 48, 0, $0, &fl) } }
        guard n == 48 else { close(fd); return }
        let t = TimeClient.now() - 0.25
        var r = [UInt8](repeating: 0, count: 48)
        r[0] = 0x24; r[1] = 1; r[12...15] = ArraySlice(Array("GPS\0".utf8))
        r[24...31] = buf[40...47]
        NTP.put(t, into: &r, at: 32); NTP.put(t, into: &r, at: 40)
        _ = withUnsafePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, r, 48, 0, $0, fl) } }
        close(fd)
    }
    let (reply, t4) = try await TimeClient.query("::1", port: port)
    await server.value
    #expect(abs(NTP.measure(reply, received: t4).offset + 0.25) < 0.05)
    #expect(reply.referenceID == "GPS")
}
