import Foundation
import Testing
@testable import PacketNet

@Test func pingLoopbackEndToEnd() async throws {
    var options = PingOptions()
    options.count = 3
    options.interval = .milliseconds(50)
    let run = UUID()
    var replies: [PingReply] = []
    for try await r in ICMPPing.run(host: "127.0.0.1", options: options, run: run) { replies.append(r) }

    #expect(replies.map(\.sequence) == [1, 2, 3])
    #expect(replies.allSatisfy { $0.rttMs != nil && $0.problem == nil })
    #expect(replies.allSatisfy { ($0.rttMs ?? 99) < 50 })
    #expect(await Courier.shared.takeLog(for: run).count == 3)   // every echo went through the Courier
}

@Test func pingResolvesNames() async throws {
    #expect(try await ICMPPing.resolveIPv4("192.0.2.1") == "192.0.2.1")
    #expect(try await ICMPPing.resolveIPv4("localhost") == "127.0.0.1")
}

@Test func sweepFindsLoopbackAndIgnoresSilence() async throws {
    let run = UUID()
    // 192.0.2.x is TEST-NET-1: nothing answers there.
    let hits = try await ICMPSweep.run(targets: ["127.0.0.1", "192.0.2.77"], timeout: .milliseconds(500), run: run)
    #expect(hits.map(\.address) == ["127.0.0.1"])
    #expect((hits.first?.rttMs ?? 99) < 50)
    #expect(await Courier.shared.takeLog(for: run).count == 2)
}
