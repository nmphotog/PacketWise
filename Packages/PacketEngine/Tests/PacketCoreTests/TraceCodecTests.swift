import Testing
@testable import PacketCore

/// A Time Exceeded quoting a UDP probe to 1.1.1.1, dst port 33440, from a router at 10.0.0.1.
@Test func parsesEmbeddedUDPPorts() throws {
    var d: [UInt8] = [0x45, 0, 0, 56, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 192, 168, 0, 15]   // outer IPv4
    d += [11, 0, 0, 0, 0, 0, 0, 0]                                                               // time exceeded
    d += [0x45, 0, 0, 28, 0x12, 0x34, 0, 0, 1, 17, 0, 0, 192, 168, 0, 15, 1, 1, 1, 1]            // quoted IPv4, UDP
    d += [0xC3, 0x50, 0x82, 0xA0, 0, 8, 0, 0]                                                    // src 50000, dst 33440
    let m = try #require(ICMPCodec.parse(d))
    #expect(m.type == ICMPCodec.timeExceeded)
    #expect(m.embeddedProtocol == 17 && m.embeddedDestination == IPv4Address.parse("1.1.1.1"))
    #expect(m.embeddedSourcePort == 50000 && m.embeddedDestinationPort == 33440)
    #expect(m.embeddedSequence == nil)
}

@Test func parsesEmbeddedTCPAndEcho() throws {
    var tcp: [UInt8] = [0x45, 0, 0, 56, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 192, 168, 0, 15, 3, 13, 0, 0, 0, 0, 0, 0]
    tcp += [0x45, 0, 0, 40, 0, 0, 0x40, 0, 1, 6, 0, 0, 192, 168, 0, 15, 8, 8, 8, 8, 0xEA, 0x60, 0x01, 0xBB, 0, 0, 0, 1]
    let t = try #require(ICMPCodec.parse(tcp))
    #expect(t.type == ICMPCodec.unreachable && t.code == 13)
    #expect(t.embeddedProtocol == 6 && t.embeddedSourcePort == 60000 && t.embeddedDestinationPort == 443)

    var echo: [UInt8] = [11, 0, 0, 0, 0, 0, 0, 0]   // no outer header, as some sockets deliver
    echo += [0x45, 0, 0, 28, 0, 0, 0, 0, 1, 1, 0, 0, 192, 168, 0, 15, 9, 9, 9, 9]
    echo += ICMPCodec.makeEchoRequest(identifier: 7, sequence: 42, payloadSize: 0)
    let e = try #require(ICMPCodec.parse(echo))
    #expect(e.embeddedProtocol == 1 && e.embeddedSequence == 42 && e.embeddedSourcePort == nil)
}
