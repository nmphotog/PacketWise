import Testing
@testable import PacketCore

private func iface(_ a: String, _ prefix: Int) -> NetworkInterface {
    NetworkInterface(name: "en0", address: IPv4Address.parse(a)!, netmask: prefix == 0 ? 0 : ~UInt32(0) << (32 - prefix))
}

@Test func scanTargetsCoverSubnetMinusSelf() {
    let t = iface("192.168.0.15", 24).scanTargets
    #expect(t.count == 253 && t.first == IPv4Address.parse("192.168.0.1") && t.last == IPv4Address.parse("192.168.0.254"))
    #expect(!t.contains(IPv4Address.parse("192.168.0.15")!))
    #expect(iface("10.0.0.5", 22).scanTargets.count == 1021)
    #expect(iface("10.0.0.1", 30).scanTargets == [IPv4Address.parse("10.0.0.2")!])
}

@Test func largeSubnetsLimitedToOwn24AndTinyOnesEmpty() {
    let t = iface("10.20.30.40", 16).scanTargets
    #expect(t.count == 253 && t.first == IPv4Address.parse("10.20.30.1"))
    #expect(iface("10.0.0.0", 31).scanTargets.isEmpty)
    #expect(iface("10.0.0.1", 32).scanTargets.isEmpty)
}

@Test func durationValues() {
    #expect(Duration.milliseconds(1500).inMilliseconds == 1500)
    #expect(Duration.milliseconds(250).inSeconds == 0.25)
    #expect(Duration.milliseconds(-5).pollMilliseconds == 0)
    #expect(Duration.seconds(3).pollMilliseconds == 3000)
}
