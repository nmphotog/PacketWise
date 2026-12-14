import Testing
@testable import PacketCore

@Test func ipv6Scopes() {
    #expect(IPv6Scope(address: "fe80::1c2a:3bff:fe4d:7e01") == .linkLocal)
    #expect(IPv6Scope(address: "FE80::1%en0") == .linkLocal)
    #expect(IPv6Scope(address: "febf::1") == .linkLocal)
    #expect(IPv6Scope(address: "fec0::1") == .global)          // just past fe80::/10
    #expect(IPv6Scope(address: "fd12:3456::1") == .uniqueLocal)
    #expect(IPv6Scope(address: "fc00::1") == .uniqueLocal)
    #expect(IPv6Scope(address: "2001:db8::10") == .global)
    #expect(IPv6Scope(address: "::1") == .loopback)
}
