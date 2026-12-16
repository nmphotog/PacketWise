import Testing
@testable import PacketCore

@Test func wakeParsesTheUsualMACFormats() {
    let mac: [UInt8] = [0x3C, 0x52, 0x82, 0x1A, 0x9F, 0x04]
    for t in ["3c:52:82:1a:9f:04", "3C-52-82-1A-9F-04", "3c52.821a.9f04", "3c52821a9f04", " 3C:52:82:1A:9F:04 "] {
        #expect(WakeOnLAN.parseMAC(t) == mac, "\(t)")
    }
    for t in ["3c:52:82:1a:9f", "3c:52:82:1a:9f:04:00", "3c:52-82:1a:9f:04", "3c5:282:1a9:f04", "zz:52:82:1a:9f:04",
              "01:00:5e:00:00:fb", "00:00:00:00:00:00", ""] {
        #expect(WakeOnLAN.parseMAC(t) == nil, "\(t)")
    }
    #expect(WakeOnLAN.text(mac) == "3C:52:82:1A:9F:04")
}

@Test func wakeMagicPacketIsSyncThenSixteenCopies() {
    let mac: [UInt8] = [0x3C, 0x52, 0x82, 0x1A, 0x9F, 0x04]
    let p = WakeOnLAN.magicPacket(mac)
    #expect(p.count == WakeOnLAN.packetBytes)
    #expect(p.prefix(6).allSatisfy { $0 == 0xFF })
    for k in 0..<16 { #expect(Array(p[(6 + k * 6)..<(12 + k * 6)]) == mac) }
}
