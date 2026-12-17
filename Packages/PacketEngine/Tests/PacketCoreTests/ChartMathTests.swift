import Testing
@testable import PacketCore

@Test func offsetScaleCentresOnZeroAndKeepsOrder() {
    #expect(OffsetScale.position(0) == 0.5)
    #expect(OffsetScale.position(5) > 0.5 && OffsetScale.position(-5) < 0.5)
    #expect(abs(OffsetScale.position(5) - 0.5 - (0.5 - OffsetScale.position(-5))) < 1e-12)
    #expect(OffsetScale.position(4_800) > OffsetScale.position(14))
    #expect(OffsetScale.position(1_000_000) == 1 && OffsetScale.position(-1_000_000) == 0)
    #expect(abs(OffsetScale.log10(1000) - 3) < 1e-9 && abs(OffsetScale.ln(1) ) < 1e-12)
}

@Test func answerAgreementFindsTheOddOneOut() {
    let a = ["93.184.216.34"], b = ["93.184.215.14"]
    #expect(AnswerAgreement.classify([a, a, a, b]) == [.agree, .agree, .agree, .differs])
    #expect(AnswerAgreement.classify([a, nil, a]) == [.agree, .failed, .agree])
    #expect(AnswerAgreement.classify([a, b]) == [.differs, .differs])          // no majority: can't say who's right
    #expect(AnswerAgreement.classify([["x", "y"], ["y", "x"]]) == [.agree, .agree])   // order doesn't matter
    #expect(AnswerAgreement.classify([a]) == [.agree])
    #expect(AnswerAgreement.classify([[], []]) == [.agree, .agree])           // both empty: same answer
}

@Test func hopLatencyFindsTheLinkThatAddsDelay() {
    let path: [(hop: Int, ms: Double?)] = [(1, 2), (2, 9.8), (3, 11.2), (4, 12), (5, 49.6), (6, 51.3), (7, nil), (8, 52.4)]
    let j = HopLatency.biggestJump(path)
    #expect(j?.from == 4 && j?.to == 5 && j?.persists == true)
    #expect(abs((j?.deltaMs ?? 0) - 37.6) < 1e-9)
    // One router slow to answer, later hops back to normal: not a slow link.
    let blip: [(hop: Int, ms: Double?)] = [(1, 2), (2, 10), (3, 80), (4, 12), (5, 13)]
    #expect(HopLatency.biggestJump(blip)?.to == 3 && HopLatency.biggestJump(blip)?.persists == false)
    #expect(HopLatency.biggestJump([(1, 2), (2, 5)]) == nil)          // under 10 ms
    #expect(HopLatency.median([3, 1, 2]) == 2 && HopLatency.median([1, 2, 3, 4]) == 2.5 && HopLatency.median([]) == nil)
}
