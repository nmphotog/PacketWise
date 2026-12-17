import Darwin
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
    #expect(HostLookupError.ipv6Address("::1").localizedDescription.hasPrefix("This tool works over IPv4 for now"))
}

@Test func anyLookupTakesBothFamilies() async throws {
    #expect(try await HostLookup.any("192.0.2.1") == ResolvedHost(address: "192.0.2.1", isIPv6: false))
    #expect(try await HostLookup.any("fd37:5753:430c:4aee:b66a:e44d:1c00:0") == ResolvedHost(address: "fd37:5753:430c:4aee:b66a:e44d:1c00:0", isIPv6: true))
    #expect(try await HostLookup.any("[2001:db8::1]") == ResolvedHost(address: "2001:db8::1", isIPv6: true))
    #expect(try await HostLookup.any("fe80::1%lo0") == ResolvedHost(address: "fe80::1%lo0", isIPv6: true))
    #expect(try await HostLookup.any("localhost").address.isEmpty == false)
    await #expect(throws: HostLookupError.notFound("no-such-host.invalid")) { _ = try await HostLookup.any("no-such-host.invalid") }
    #expect(SocketAddress("fe80::1%lo0", port: 0)?.family == AF_INET6)
    #expect(SocketAddress("fe80::1%nosuchif9", port: 0) == nil)
    #expect(SocketAddress("[::1]", port: 123)?.family == AF_INET6)
}

@Test func tcpConnectReachesIPv6Loopback() async throws {
    // Nothing listens on ::1 port 9 here: an immediate refusal proves the IPv6 connect itself went out.
    let r = await TCPProbe.connect(host: "::1", port: 9, timeout: .seconds(2))
    #expect(r.outcome == .closed)
}
