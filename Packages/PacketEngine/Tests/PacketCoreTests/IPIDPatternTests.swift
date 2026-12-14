import Testing
@testable import PacketCore

@Test func classifiesIPIDPatterns() {
    #expect(IPIDPattern.classify([1, 2]) == .tooFew)
    #expect(IPIDPattern.classify([0, 0, 0, 0]) == .zero)
    #expect(IPIDPattern.classify([77, 77, 77]) == .constant(77))
    #expect(IPIDPattern.classify([100, 101, 102, 103]) == .steady(step: 1))
    #expect(IPIDPattern.classify([65534, 65535, 0, 1]) == .steady(step: 1))      // wraps
    #expect(IPIDPattern.classify([10, 40, 55, 120]) == .rising(average: 36))
    #expect(IPIDPattern.classify([5000, 120, 61000, 33]) == .random)
    #expect(IPIDPattern.classify([10, 9, 8]) == .random)                         // going down isn't a counter
}

@Test func parsesIPIDFromHeader() {
    // 20-byte IPv4 header with ID 0xBEEF and TTL 64, then an echo reply.
    var d: [UInt8] = [0x45, 0, 0, 28, 0xBE, 0xEF, 0x40, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]
    d += [0, 0, 0, 0, 0x12, 0x34, 0, 7]
    let m = ICMPCodec.parse(d)
    #expect(m?.ipID == 0xBEEF && m?.ipTTL == 64 && m?.sequence == 7)
    #expect(ICMPCodec.parse([0, 0, 0, 0, 0x12, 0x34, 0, 7])?.ipID == nil)     // no header, no ID
}
