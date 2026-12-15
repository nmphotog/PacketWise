import Testing
@testable import PacketNet

@Test func literalsPassThroughAndUnknownNamesSaySo() async throws {
    #expect(try await HostLookup.ipv4("192.168.0.1") == "192.168.0.1")
    // .invalid is reserved (RFC 6761): it never resolves, anywhere.
    await #expect(throws: HostLookupError.notFound("nothing.invalid")) { try await HostLookup.ipv4("nothing.invalid") }
    #expect(HostLookupError.ipv6Only("v6.example").localizedDescription.contains("only IPv6"))
}
