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
