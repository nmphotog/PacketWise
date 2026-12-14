import Testing
@testable import PacketCore

@Test func checksumKnownVector() {
    // RFC 1071 example words 0001 f203 f4f5 f6f7 sum to ddf2; checksum is its complement.
    #expect(ICMPCodec.checksum([0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]) == ~UInt16(0xddf2))
}

@Test func echoRequestChecksumsToZero() {
    let p = ICMPCodec.makeEchoRequest(identifier: 0x1234, sequence: 7, payloadSize: 56)
    #expect(p.count == 64)
    #expect(p[0] == 8 && p[8] == 0x50 && p[9] == 0x57)
    #expect(ICMPCodec.checksum(p) == 0)   // a correct checksum makes the whole packet sum to zero
    let odd = ICMPCodec.makeEchoRequest(identifier: 1, sequence: 1, payloadSize: 33)
    #expect(ICMPCodec.checksum(odd) == 0)
}

@Test func parsesReplyWithAndWithoutIPHeader() {
    var reply = ICMPCodec.makeEchoRequest(identifier: 9, sequence: 42, payloadSize: 8)
    reply[0] = ICMPCodec.echoReply
    let bare = ICMPCodec.parse(reply)
    #expect(bare?.type == 0 && bare?.sequence == 42 && bare?.ipTTL == nil)

    let ipHeader: [UInt8] = [0x45, 0, 0, 0, 0, 0, 0, 0, 57, 1, 0, 0, 192, 0, 2, 1, 192, 0, 2, 9]
    let withHeader = ICMPCodec.parse(ipHeader + reply)
    #expect(withHeader?.sequence == 42 && withHeader?.ipTTL == 57)
}

@Test func timeExceededCarriesOriginalSequence() {
    let original = ICMPCodec.makeEchoRequest(identifier: 9, sequence: 5, payloadSize: 8)
    let innerIP: [UInt8] = [0x45, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 192, 0, 2, 9, 1, 1, 1, 1]
    let err: [UInt8] = [ICMPCodec.timeExceeded, 0, 0, 0, 0, 0, 0, 0] + innerIP + Array(original.prefix(8))
    let m = ICMPCodec.parse(err)
    #expect(m?.type == 11 && m?.embeddedSequence == 5)
}

@Test func pingStats() {
    var s = PingStats()
    for r in [10.0, 12.0, nil, 11.0, 15.0] { s.record(r) }
    #expect(s.sent == 5 && s.received == 4)
    #expect(s.lossPercent == 20)
    #expect(s.minMs == 10 && s.maxMs == 15)
    #expect(s.avgMs == 12)
    #expect(s.jitterMs == 7.0 / 3.0)   // |12-10| + |11-12| + |15-11| = 7 over 3 pairs
}
