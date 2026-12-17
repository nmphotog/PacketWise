import Testing
@testable import PacketNet

@Test func traceParsing() {
    let sample = "fl=123\nh=1.1.1.1\nip=203.0.113.7\nts=1797271545.1\nvisit_scheme=https\n"
    #expect(PublicAddress.parseTrace(sample) == "203.0.113.7")
    #expect(PublicAddress.parseTrace("h=1.1.1.1\n") == nil)
    #expect(PublicAddress.parseTrace("ip=\n") == nil)
}

@Test func snapshotOnThisMac() async {
    // Smoke test: reading the snapshot must not crash; values depend on the machine.
    let s = await NetworkSnapshot.current()
    if let v4 = s.ipv4 { #expect(v4.prefixLength > 0) }
    for a in s.ipv6 { #expect(a.prefixLength <= 128) }
    #expect(s.dnsServers.count <= 8)
}

@Test func gateway4SkipsIPv6() {
    // iOS on a dual-stack LAN can list the fe80:: gateway first.
    var s = NetworkSnapshot.empty
    s.gateways = ["fe80::1%en0", "192.168.0.1"]
    #expect(s.gateway4 == "192.168.0.1")
    s.gateways = ["fe80::1%en0"]
    #expect(s.gateway4 == nil)
}
