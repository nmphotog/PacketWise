import Testing
@testable import PacketCore

@Test func parsesListsAndRanges() throws {
    #expect(try PortList.parse("22, 80 443\n8000-8002") == [22, 80, 443, 8000, 8001, 8002])
    #expect(try PortList.parse("443,443, 80") == [443, 80])
    #expect(try PortList.parse("1-256").count == 256)
}

@Test func rejectsBadInput() {
    #expect(throws: PortList.ParseError.empty) { try PortList.parse("  ,  ") }
    #expect(throws: PortList.ParseError.badToken("ssh")) { try PortList.parse("ssh") }
    #expect(throws: PortList.ParseError.badToken("1-2-3")) { try PortList.parse("1-2-3") }
    #expect(throws: PortList.ParseError.outOfRange("0")) { try PortList.parse("0") }
    #expect(throws: PortList.ParseError.outOfRange("70000")) { try PortList.parse("70000") }
    #expect(throws: PortList.ParseError.outOfRange("90-80")) { try PortList.parse("90-80") }
    #expect(throws: PortList.ParseError.tooMany(1000)) { try PortList.parse("1-1000") }
    #expect(throws: PortList.ParseError.tooMany(257)) { try PortList.parse("1-200, 300-356, 400") }
}

@Test func presetsParseAndHaveNames() throws {
    for p in PortList.presets { #expect(try !PortList.parse(p.ports).isEmpty) }
    #expect(PortList.service(443) == "https" && PortList.service(12345) == nil)
}
