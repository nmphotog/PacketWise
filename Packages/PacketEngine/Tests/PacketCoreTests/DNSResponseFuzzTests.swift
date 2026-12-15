import Testing
@testable import PacketCore

/// A realistic answer: compressed names, CNAME chain, A, AAAA, MX, TXT, CAA, and an SOA in authority.
private func realisticResponse() -> [UInt8] {
    var m: [UInt8] = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 6, 0, 1, 0, 0]
    m += try! DNSCodec.encodeName("www.example.com") + [0, 1, 0, 1]     // question at offset 12
    let www: [UInt8] = [0xC0, 12], example: [UInt8] = [0xC0, 16]        // pointers: www.example.com, example.com
    func rr(_ name: [UInt8], _ type: UInt16, _ data: [UInt8]) -> [UInt8] {
        name + [UInt8(type >> 8), UInt8(type & 0xFF), 0, 1, 0, 0, 0x0E, 0x10, UInt8(data.count >> 8), UInt8(data.count & 0xFF)] + data
    }
    m += rr(www, 5, example)                                                       // CNAME
    m += rr(example, 1, [93, 184, 215, 14])                                        // A
    m += rr(example, 28, [UInt8](repeating: 0, count: 15) + [1])                   // AAAA ::1
    m += rr(example, 15, [0, 10, 4] + Array("mail".utf8) + example)                // MX
    m += rr(example, 16, [5] + Array("hello".utf8) + [3] + Array("v=1".utf8))      // TXT
    m += rr(example, 257, [0, 5] + Array("issue".utf8) + Array("letsencrypt.org".utf8))   // CAA
    m += rr(example, 6, [2] + Array("ns".utf8) + example + [10] + Array("hostmaster".utf8) + example
            + [0, 0, 0, 1, 0, 0, 0x1C, 0x20, 0, 0, 0x0E, 0x10, 0, 0x12, 0x75, 0, 0, 0, 0x0E, 0x10])   // SOA
    return m
}

@Test func realisticResponseParses() throws {
    let r = try DNSCodec.parse(realisticResponse())
    #expect(r.id == 0x1234 && r.rcode == 0 && r.recursionAvailable)
    #expect(r.answers.map(\.data) == [
        .name("example.com"), .address("93.184.215.14"), .address("::1"),
        .mx(preference: 10, exchange: "mail.example.com"), .txt(["hello", "v=1"]),
        .caa(flags: 0, tag: "issue", value: "letsencrypt.org"),
    ])
    #expect(r.answers.first?.name == "www.example.com")
    if case let .soa(mname, rname, serial, _, _, _, _)? = r.authority.first?.data {
        #expect(mname == "ns.example.com" && rname == "hostmaster.example.com" && serial == 1)
    } else {
        Issue.record("no SOA")
    }
}

/// Mutations of a real answer reach the record parsers, not just the header.
@Test func responseParserSurvivesFuzzing() {
    var rng = SystemRandomNumberGenerator()
    let seed = realisticResponse()
    for n in 0...seed.count { _ = try? DNSCodec.parse(Array(seed.prefix(n))) }
    for _ in 0..<20_000 {
        var b = seed
        for _ in 0..<Int.random(in: 1...6, using: &rng) { b[Int.random(in: 0..<b.count, using: &rng)] = UInt8.random(in: 0...255, using: &rng) }
        if Bool.random(using: &rng) { b = Array(b.prefix(Int.random(in: 0...b.count, using: &rng))) }
        if let r = try? DNSCodec.parse(b) {
            for rec in r.answers + r.authority + r.additional { _ = rec.data.text }
        }
    }
    // A pointer to itself must be refused, not followed forever.
    var loop = seed
    loop[33] = 0xC0; loop[34] = 33      // the first answer's name (offset 33) now points at itself
    #expect(throws: DNSCodecError.malformed) { try DNSCodec.parse(loop) }
}
