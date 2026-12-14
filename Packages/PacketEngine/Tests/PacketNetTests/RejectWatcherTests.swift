import Foundation
import Testing
@testable import PacketNet
import PacketCore

/// firewalld's REJECT for a TCP SYN to 192.168.0.130:8443: ICMP 3/13 quoting the SYN.
@Test func recordsFirewallRejectByQuotedPort() async throws {
    let socket = try ICMPSocket(ttl: nil, dontFragment: false)
    let w = RejectWatcher(socket: socket, target: IPv4Address.parse("192.168.0.130")!)
    var icmp: [UInt8] = [3, 13, 0, 0, 0, 0, 0, 0]
    icmp += [0x45, 0, 0, 64, 0, 0, 0x40, 0, 64, 6, 0, 0, 192, 168, 0, 15, 192, 168, 0, 130]
    icmp += [0xF4, 0xCB, 0x20, 0xFB, 0, 0, 0, 1]          // src 62667 → dst 8443
    w.record(try #require(ICMPCodec.parse(icmp)))
    var other = icmp; other[27] = 131                     // quoted destination .131: not ours
    other[30] = 0x01; other[31] = 0xBB                     // port 443
    w.record(try #require(ICMPCodec.parse(other)))
    #expect(RejectWatcher.reason(13) == "administratively prohibited")
    let codes = await w.stop()
    #expect(codes == [8443: 13])
}
