import Foundation
import Darwin
import Testing
@testable import PacketNet
import PacketCore

/// A fake NetBIOS responder on a loopback port answers with a Windows-style status.
@Test func netbiosStatusFromFakeResponder() async throws {
    let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    defer { close(fd) }
    var sin = sockaddr_in()
    sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    sin.sin_family = sa_family_t(AF_INET)
    sin.sin_addr.s_addr = inet_addr("127.0.0.1")
    _ = withUnsafePointer(to: &sin) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &sin) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
    let port = UInt16(bigEndian: sin.sin_port)

    DispatchQueue.global().async {
        var buf = [UInt8](repeating: 0, count: 256)
        var from = sockaddr_storage()
        var flen = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let n = withUnsafeMutablePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &flen) } }
        guard n >= 2 else { return }
        func padded(_ s: String) -> [UInt8] { Array(s.utf8) + [UInt8](repeating: 0x20, count: 15 - s.utf8.count) }
        var m: [UInt8] = [buf[0], buf[1], 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]
        m += Array(buf[12..<46]) + [0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0]
        var rdata: [UInt8] = [2] + padded("LAB-PC") + [0x00, 0x04, 0x00] + padded("LABNET") + [0x00, 0x84, 0x00]
        rdata += [0x02, 0x11, 0x22, 0x33, 0x44, 0x55]
        m += [0, UInt8(rdata.count)] + rdata
        _ = withUnsafePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, m, m.count, 0, $0, flen) } }
    }
    let s = try #require(await NetBIOS.status(of: "127.0.0.1", port: port, run: UUID()))
    #expect(s.computerName == "LAB-PC" && s.workgroup == "LABNET" && s.mac == "02:11:22:33:44:55")
}

/// Nothing listening: ICMP port unreachable comes back as a refusal, so it's nil and quick.
@Test func netbiosNoListenerIsNil() async {
    let start = ContinuousClock.now
    let s = await NetBIOS.status(of: "127.0.0.1", port: 9, timeout: .seconds(1), run: UUID())
    #expect(s == nil)
    #expect(ContinuousClock.now - start < .milliseconds(900))
}
