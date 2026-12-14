import Testing
@testable import PacketCore

@Test func buildsNodeStatusRequest() {
    let q = NetBIOSCodec.nodeStatusRequest(id: 0x1234)
    #expect(q.count == 50)
    #expect(Array(q[0..<12]) == [0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0])
    #expect(q[12] == 0x20 && q[13] == 0x43 && q[14] == 0x4B)    // "*" → "CK"
    #expect(q[15...44].allSatisfy { $0 == 0x41 })               // padding → "A"
    #expect(Array(q[45...]) == [0x00, 0x00, 0x21, 0x00, 0x01])
}

private func padded(_ s: String) -> [UInt8] {
    Array(s.utf8) + [UInt8](repeating: 0x20, count: 15 - s.utf8.count)
}

/// A Windows-style answer: WORKSTATION <00> unique, WORKGROUP <00> group, then the MAC.
private func sampleReply(mac: [UInt8]) -> [UInt8] {
    var m: [UInt8] = [0x12, 0x34, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]
    m += [0x20] + [0x43, 0x4B] + [UInt8](repeating: 0x41, count: 30) + [0x00]
    m += [0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0]
    var rdata: [UInt8] = [3]
    rdata += padded("DESK-01") + [0x20, 0x04, 0x00]   // file server <20>, unique
    rdata += padded("DESK-01") + [0x00, 0x04, 0x00]   // workstation <00>, unique
    rdata += padded("WORKGROUP") + [0x00, 0x84, 0x00] // group <00>
    rdata += mac + [UInt8](repeating: 0, count: 40)   // MAC, then statistics
    m += [UInt8(rdata.count >> 8), UInt8(rdata.count & 0xFF)] + rdata
    return m
}

@Test func parsesNodeStatusReply() throws {
    let s = try #require(NetBIOSCodec.parse(sampleReply(mac: [0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]), expectedID: 0x1234))
    #expect(s.names.count == 3)
    #expect(s.computerName == "DESK-01" && s.workgroup == "WORKGROUP")
    #expect(s.mac == "00:1a:2b:3c:4d:5e")
}

@Test func sambaZeroMACAndBadInput() {
    #expect(NetBIOSCodec.parse(sampleReply(mac: [0, 0, 0, 0, 0, 0]))?.mac == nil)
    #expect(NetBIOSCodec.parse(sampleReply(mac: [1, 2, 3, 4, 5, 6]), expectedID: 0x9999) == nil)
    var truncated = sampleReply(mac: [1, 2, 3, 4, 5, 6]); truncated.removeLast(80)
    #expect(NetBIOSCodec.parse(truncated) == nil)
    #expect(NetBIOSCodec.parse(NetBIOSCodec.nodeStatusRequest(id: 1)) == nil)   // a query isn't a reply
}

@Test func bonjourCatalog() {
    #expect(BonjourCatalog.symbol(for: ["_ssh._tcp", "_ipp._tcp."]) == "printer")
    #expect(BonjourCatalog.symbol(for: ["_ssh._tcp", "_http._tcp"]) == nil)
    #expect(Set(BonjourCatalog.types).count == BonjourCatalog.types.count)
    #expect(BonjourCatalog.types.allSatisfy { $0.hasPrefix("_") && $0.hasSuffix("._tcp") })
}

@Test func bonjourLabelsMergeSameKind() {
    #expect(BonjourCatalog.labels(for: ["_ipp._tcp", "_pdl-datastream._tcp", "_ipps._tcp", "_airplay._tcp"])
            == ["Printer (IPP, 9100, IPPS)", "AirPlay"])
    #expect(BonjourCatalog.labels(for: ["_smb._tcp", "_ssh._tcp", "_unknown._tcp"]) == ["SMB", "SSH"])
}
