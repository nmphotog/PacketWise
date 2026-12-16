import Testing
@testable import PacketCore

private func reply(t1: Double, t2: Double, t3: Double, stratum: UInt8 = 1, ref: [UInt8] = Array("GPS\0".utf8), li: UInt8 = 0) -> [UInt8] {
    var p = [UInt8](repeating: 0, count: 48)
    p[0] = li << 6 | 4 << 3 | 4
    p[1] = stratum; p[3] = UInt8(bitPattern: -20)
    p[4...7] = [0, 0, 0x80, 0]             // root delay, 16.16 seconds: 0x00008000 = 0.5 s
    p[12...15] = ArraySlice(ref)
    NTP.put(t1, into: &p, at: 24); NTP.put(t2, into: &p, at: 32); NTP.put(t3, into: &p, at: 40)
    return p
}

@Test func ntpRequestIsVersion4ClientWithOurTimestamp() {
    let t1 = 3_975_000_000.25
    let p = NTP.request(transmit: t1)
    #expect(p.count == 48 && p[0] == 0x23)
    #expect(abs(NTP.time(p, 40) - t1) < 1e-6)
}

@Test func ntpOffsetAndDelay() throws {
    // Server 12 ms ahead; 20 ms each way; 1 ms in the server.
    let t1 = 3_975_000_000.0
    let r = try NTP.parse(reply(t1: t1, t2: t1 + 0.020 + 0.012, t3: t1 + 0.021 + 0.012), sentAt: t1)
    let m = NTP.measure(r, received: t1 + 0.041)
    #expect(abs(m.offset - 0.012) < 1e-6)
    #expect(abs(m.delay - 0.040) < 1e-6)
    #expect(r.stratum == 1 && r.referenceID == "GPS" && r.version == 4 && r.precision == -20)
    #expect(abs(r.rootDelay - 0.5) < 1e-9)
}

@Test func ntpRefusesRepliesThatArentOurs() {
    let t1 = 3_975_000_000.0
    #expect(throws: NTP.ParseError.notOurs) { try NTP.parse(reply(t1: t1 + 1, t2: t1, t3: t1), sentAt: t1) }
    #expect(throws: NTP.ParseError.short) { try NTP.parse([0x24], sentAt: t1) }
    var client = reply(t1: t1, t2: t1, t3: t1); client[0] = 0x23
    #expect(throws: NTP.ParseError.notServerMode(3)) { try NTP.parse(client, sentAt: t1) }
    #expect(throws: NTP.ParseError.unsynchronized) { try NTP.parse(reply(t1: t1, t2: t1, t3: t1, li: 3), sentAt: t1) }
}

@Test func ntpKissOfDeathAndIPv4Reference() throws {
    let t1 = 3_975_000_000.0
    let kod = try NTP.parse(reply(t1: t1, t2: 0, t3: 0, stratum: 0, ref: Array("RATE".utf8), li: 3), sentAt: t1)
    #expect(kod.kissCode == "RATE")
    let s3 = try NTP.parse(reply(t1: t1, t2: t1, t3: t1, stratum: 3, ref: [17, 253, 4, 125]), sentAt: t1)
    #expect(s3.referenceID == "17.253.4.125" && s3.kissCode == nil)
}
