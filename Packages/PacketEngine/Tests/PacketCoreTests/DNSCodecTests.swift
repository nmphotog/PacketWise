import Testing
@testable import PacketCore

@Test func buildsQueryBytes() throws {
    let q = try DNSCodec.query(name: "example.com", type: DNSType.a.rawValue, id: 0x1234)
    let expected: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1,
                             7] + Array("example".utf8) + [3] + Array("com".utf8) + [0,
                             0, 1, 0, 1,
                             0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]
    #expect(q == expected)
    #expect(throws: DNSCodecError.badName("bad..name")) { try DNSCodec.encodeName("bad..name") }
    #expect(throws: DNSCodecError.badName("ünicode.com")) { try DNSCodec.encodeName("ünicode.com") }
    #expect(try DNSCodec.encodeName("example.com.") == DNSCodec.encodeName("example.com"))
}

@Test func reverseNames() {
    #expect(DNSCodec.reverseName(for: "192.0.2.10") == "10.2.0.192.in-addr.arpa")
    #expect(DNSCodec.reverseName(for: "2001:db8::1")?.hasPrefix("1.0.0.0.0.0.0.0") == true)
    #expect(DNSCodec.reverseName(for: "2001:db8::1")?.hasSuffix("8.b.d.0.1.0.0.2.ip6.arpa") == true)
    #expect(DNSCodec.reverseName(for: "example.com") == nil)
}

/// A hand-built answer to "example.com MX" with compression pointers into the question.
private func mxResponse() -> [UInt8] {
    var m: [UInt8] = [0xAB, 0xCD, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]
    m += [7] + Array("example".utf8) + [3] + Array("com".utf8) + [0]   // question name at offset 12
    m += [0, 15, 0, 1]
    // Answer 1: name -> pointer to 12, MX 10 mail.<pointer 12>
    m += [0xC0, 12, 0, 15, 0, 1, 0, 0, 0x0E, 0x10, 0, 9, 0, 10, 4] + Array("mail".utf8) + [0xC0, 12]
    // Answer 2: TXT with two strings
    m += [0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, 8, 3] + Array("abc".utf8) + [3] + Array("def".utf8)
    return m
}

@Test func parsesCompressedResponse() throws {
    let r = try DNSCodec.parse(mxResponse())
    #expect(r.id == 0xABCD && r.rcode == 0 && r.recursionAvailable && !r.truncated)
    #expect(r.answers.count == 2)
    #expect(r.answers[0].name == "example.com" && r.answers[0].ttl == 3600)
    #expect(r.answers[0].data == .mx(preference: 10, exchange: "mail.example.com"))
    #expect(r.answers[1].data == .txt(["abc", "def"]))
}

@Test func rejectsMalformedAndLoops() {
    var truncated = mxResponse()
    truncated.removeLast(5)
    #expect(throws: DNSCodecError.malformed) { try DNSCodec.parse(truncated) }

    // A name that points at itself must not hang.
    var loop: [UInt8] = [0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]
    loop += [0xC0, 12, 0, 1, 0, 1]
    #expect(throws: DNSCodecError.malformed) { try DNSCodec.parse(loop) }
}

@Test func parsesAddressRecords() throws {
    var m: [UInt8] = [0, 2, 0x85, 0x83, 0, 0, 0, 2, 0, 0, 0, 0]   // NXDOMAIN flag set, AA set
    m += [0, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 192, 0, 2, 1]               // root A 192.0.2.1
    m += [0, 0, 28, 0, 1, 0, 0, 0, 5, 0, 16, 0x20, 0x01, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [1]
    let r = try DNSCodec.parse(m)
    #expect(r.rcodeLabel == "NXDOMAIN" && r.authoritative)
    #expect(r.answers.map(\.data) == [.address("192.0.2.1"), .address("2001:db8::1")])
}
