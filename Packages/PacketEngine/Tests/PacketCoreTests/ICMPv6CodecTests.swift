import Testing
@testable import PacketCore

@Test func icmpv6EchoRequestLeavesTheChecksumToTheKernel() {
    let p = ICMPv6Codec.makeEchoRequest(identifier: 0x1234, sequence: 7, payloadSize: 4)
    #expect(p == [128, 0, 0, 0, 0x12, 0x34, 0, 7, 0x50, 0x57, 2, 3])
}

@Test func icmpv6ParsesRepliesAndErrors() {
    #expect(ICMPv6Codec.parse([129, 0, 0xAB, 0xCD, 0x12, 0x34, 0, 7]) ==
            .init(type: 129, code: 0, identifier: 0x1234, sequence: 7))
    #expect(ICMPv6Codec.parse([129, 0, 0, 0]) == nil)

    // Time Exceeded quoting our echo request to 2001:db8::1, sequence 9.
    let dst = IPv6Text.parse("2001:db8::1")!
    var ip6 = [UInt8](repeating: 0, count: 40)
    ip6[0] = 0x60; ip6[6] = 58; ip6[7] = 1
    for i in 0..<16 { ip6[24 + i] = UInt8(truncatingIfNeeded: dst >> (8 * (15 - i))) }
    let echo: [UInt8] = [128, 0, 0, 0, 0x12, 0x34, 0, 9]
    let te = ICMPv6Codec.parse([3, 0, 0, 0, 0, 0, 0, 0] + ip6 + echo)
    #expect(te?.embeddedSequence == 9 && te?.embeddedDestination == dst && te?.isError == true)

    // Packet Too Big carries the MTU.
    let ptb = ICMPv6Codec.parse([2, 0, 0, 0, 0, 0, 0x05, 0x00] + ip6 + echo)
    #expect(ptb?.mtu == 1280 && ptb?.embeddedSequence == 9)

    // An error too short to quote anything is still read, just without the quote.
    #expect(ICMPv6Codec.parse([1, 4, 0, 0, 0, 0, 0, 0])?.embeddedSequence == nil)
}

@Test func icmpv6ParserSurvivesGarbage() {
    var seed: UInt64 = 0x9E3779B97F4A7C15
    for _ in 0..<5_000 {
        seed = seed &* 6364136223846793005 &+ 1442695040888963407
        let n = Int(seed >> 58)
        let bytes = (0..<n).map { i in UInt8(truncatingIfNeeded: seed >> UInt64(i % 56)) }
        _ = ICMPv6Codec.parse(bytes)
        _ = ICMPv6Codec.parse([3, 0, 0, 0, 0, 0, 0, 0] + bytes)
    }
}
