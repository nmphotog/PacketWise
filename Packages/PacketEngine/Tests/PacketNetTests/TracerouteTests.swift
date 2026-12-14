import Foundation
import Testing
@testable import PacketNet

private func collect(_ host: String, _ options: TraceOptions) async throws -> (String?, [TraceHop]) {
    var resolved: String?
    var hops: [TraceHop] = []
    for try await e in Traceroute.run(host: host, options: options) {
        switch e {
        case .resolved(let r): resolved = r
        case .hop(let h): hops.append(h)
        }
    }
    return (resolved, hops)
}

/// Loopback is one hop away in every mode, and each mode reports how the target answered.
@Test func traceLoopbackAllModes() async throws {
    var o = TraceOptions()
    o.maxHops = 3
    o.timeout = .milliseconds(800)

    o.mode = .icmp
    let (r, icmp) = try await collect("127.0.0.1", o)
    #expect(r == "127.0.0.1")
    #expect(icmp.count == 1 && icmp[0].reachedDestination && icmp[0].destinationDetail == "echo reply")
    #expect(icmp[0].probes.count == 3)

    o.mode = .udp
    let (_, udp) = try await collect("127.0.0.1", o)
    #expect(udp.count == 1 && udp[0].destinationDetail == "port unreachable")

    o.mode = .tcp
    o.tcpPort = 9
    let (_, tcp) = try await collect("127.0.0.1", o)
    #expect(tcp.count == 1 && tcp[0].destinationDetail == "RST (closed)")

    // Times are taken when each answer arrives: loopback answers in well under 100 ms.
    for hop in [icmp[0], udp[0], tcp[0]] {
        #expect(hop.probes.compactMap(\.rttMs).allSatisfy { $0 < 100 })
    }
}

/// With slow pacing the three probes go out about 400 ms apart; each probe's time must run from its
/// own send to its own answer, not to when the last probe was sent.
@Test func traceTimesExcludeCourierQueueing() async throws {
    let slow = Courier(politeness: Politeness(maxConcurrent: 4, packetsPerSecond: 2.5))
    var o = TraceOptions()
    o.mode = .tcp; o.tcpPort = 9; o.maxHops = 1; o.timeout = .seconds(2)
    var hops: [TraceHop] = []
    for try await e in Traceroute.run(host: "127.0.0.1", options: o, run: UUID(), courier: slow) {
        if case .hop(let h) = e { hops.append(h) }
    }
    #expect(hops.first?.reachedDestination == true)
    #expect(hops.first?.probes.compactMap(\.rttMs).allSatisfy { $0 < 100 } == true)
}

/// An address nothing answers for runs every hop to the limit, then stops.
@Test func traceSilentTargetStopsAtMaxHops() async throws {
    var o = TraceOptions()
    o.maxHops = 2
    o.probesPerHop = 1
    o.timeout = .milliseconds(200)
    let (_, hops) = try await collect("192.0.2.1", o)
    #expect(hops.count == 2)
    #expect(hops.allSatisfy { !$0.reachedDestination })
}
