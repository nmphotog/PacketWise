import Foundation
import Testing
@testable import PacketNet
import PacketCore

@Test func rejectsNonAddressServer() async {
    await #expect(throws: DNSClientError.badServer("dns.example")) {
        try await DNSClient.query(name: "example.com", type: DNSType.a.rawValue, server: "dns.example")
    }
}

/// Live: needs the Mac to be online. Asks Cloudflare over UDP and over TCP.
@Test func liveQueryUDPAndTCP() async throws {
    let run = UUID()
    let udp = try await DNSClient.query(name: "example.com", type: DNSType.a.rawValue, server: "1.1.1.1", run: run)
    #expect(udp.response.rcode == 0 && !udp.viaTCP)
    #expect(udp.response.answers.contains { if case .address = $0.data { true } else { false } })
    let tcp = try await DNSClient.query(name: "example.com", type: DNSType.a.rawValue, server: "1.1.1.1", forceTCP: true, run: run)
    #expect(tcp.viaTCP && tcp.response.rcode == 0)
    let nx = try await DNSClient.query(name: "no-such-name.invalid", type: DNSType.a.rawValue, server: "1.1.1.1", run: run)
    #expect(nx.response.rcodeLabel == "NXDOMAIN")
    #expect(await Courier.shared.takeLog(for: run).count == 3)
}
