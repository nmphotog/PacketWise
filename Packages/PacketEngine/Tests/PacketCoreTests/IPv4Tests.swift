import Testing
@testable import PacketCore

@Test func dottedQuad() {
    #expect(IPv4.string(0xC0A8_0001) == "192.168.0.1")
    #expect(IPv4.string(0) == "0.0.0.0")
    #expect(IPv4.string(.max) == "255.255.255.255")
}

@Test func subnetMath() {
    let i = NetworkInterface(name: "en0", address: 0xC0A8_008C, netmask: 0xFFFF_FF00) // 192.168.0.140/24
    #expect(i.prefixLength == 24)
    #expect(IPv4.string(i.network) == "192.168.0.0")
    #expect(IPv4.string(i.broadcast) == "192.168.0.255")
    #expect(i.cidr == "192.168.0.0/24")
}

@Test func slash31And32() {
    let p2p = NetworkInterface(name: "en0", address: 0x0A00_0001, netmask: 0xFFFF_FFFE)
    #expect(p2p.cidr == "10.0.0.0/31")
    let host = NetworkInterface(name: "en0", address: 0x0A00_0001, netmask: .max)
    #expect(host.cidr == "10.0.0.1/32")
    #expect(host.network == host.broadcast)
}
