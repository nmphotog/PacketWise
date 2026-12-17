import Testing
@testable import PacketNet

@Test func literalsPassThroughAndUnknownNamesSaySo() async throws {
    #expect(try await HostLookup.ipv4("192.168.0.1") == "192.168.0.1")
    // .invalid is reserved (RFC 6761): it never resolves, anywhere.
    await #expect(throws: HostLookupError.notFound("nothing.invalid")) { try await HostLookup.ipv4("nothing.invalid") }
    #expect(HostLookupError.ipv6Only("v6.example").localizedDescription.contains("only IPv6"))
}

@Test func stopDoesNotWaitForTheLookup() async {
    let clock = ContinuousClock()
    let start = clock.now
    let task = Task { try await HostLookup.ipv4("slow-\(UInt32.random(in: 0...UInt32.max)).invalid") }
    task.cancel()
    _ = try? await task.value
    #expect(clock.now - start < .seconds(1))
}

@Test func traceUDPPortsNeverWrap() {
    var o = TraceOptions()
    o.udpBasePort = 65_500; o.maxHops = 64; o.probesPerHop = 5
    let f = Traceroute.udpPortsFit(o)
    #expect(Int(f.udpBasePort) + 64 * 5 - 1 == 65_535)
    #expect(Traceroute.udpPortsFit(TraceOptions()).udpBasePort == 33_434)
}

@Test func anIPv6AddressIsNamedAsSuch() async {
    for a in ["fd37:5753:430c:4aee:b66a:e44d:1c00:0", "::1", "[2001:db8::1]", "fe80::1%en0"] {
        await #expect(throws: HostLookupError.ipv6Address(a)) { _ = try await HostLookup.ipv4(a) }
    }
    #expect(HostLookupError.ipv6Address("::1").localizedDescription.hasPrefix("IPv6 addresses aren't supported yet"))
}
