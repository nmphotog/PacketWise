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
