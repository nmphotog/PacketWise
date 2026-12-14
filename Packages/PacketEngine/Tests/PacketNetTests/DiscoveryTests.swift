import Foundation
import Testing
@testable import PacketNet
import PacketCore

/// Loopback answers both ways: closed TCP ports reset, a closed UDP port draws port unreachable.
@Test func probeFindsLoopbackByTCPAndByUDP() async {
    let run = UUID()
    let tcp = await Discovery.probe("127.0.0.1", options: .init(tcp: true, udp: false), run: run)
    #expect(tcp?.method == .tcp)
    let udp = await Discovery.probe("127.0.0.1", options: .init(tcp: false, udp: true), run: run)
    #expect(udp?.method == .udp)
    let none = await Discovery.probe("127.0.0.1", options: .init(tcp: false, udp: false), run: run)
    #expect(none == nil)
    _ = await Courier.shared.takeLog(for: run)
}

/// TEST-NET-1 (192.0.2.0/24) is never routed, so it stays silent; loopback answers.
@Test func checkSilentReportsEveryTarget() async {
    let run = UUID()
    let loop = IPv4Address.parse("127.0.0.1")!
    let quiet = IPv4Address.parse("192.0.2.1")!
    var results: [UInt32: Discovery.Hit?] = [:]
    for await (a, hit) in Discovery.checkSilent([loop, quiet], options: .init(tcp: true, udp: false), run: run,
                                                ports: [9], timeout: .milliseconds(300)) {
        results[a] = hit
    }
    #expect(results.count == 2)
    #expect(results[loop]??.method == .tcp)
    #expect(results[quiet]! == nil)
    _ = await Courier.shared.takeLog(for: run)
}

@Test func reverseDNSNamesLoopback() async {
    let names = await ReverseDNS.names(for: [IPv4Address.parse("127.0.0.1")!])
    #expect(names[IPv4Address.parse("127.0.0.1")!] == "localhost")
}
