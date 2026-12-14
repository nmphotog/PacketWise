import Foundation
import Testing
@testable import PacketNet

private actor Gauge {
    var current = 0, peak = 0, total = 0
    func enter() { current += 1; total += 1; peak = max(peak, current) }
    func leave() { current -= 1 }
}

private func entry(_ i: Int) -> ActivityEntry {
    ActivityEntry(proto: .tcp, destination: "192.0.2.\(i % 254 + 1)", port: 443, bytes: 64)
}

@Test func neverExceedsConcurrencyLimit() async throws {
    let courier = Courier(politeness: Politeness(maxConcurrent: 4, packetsPerSecond: 10_000))
    let gauge = Gauge()
    let run = UUID()
    try await withThrowingTaskGroup(of: Void.self) { g in
        for i in 0..<60 {
            g.addTask {
                try await courier.send(entry(i), run: run) {
                    await gauge.enter()
                    try await Task.sleep(for: .milliseconds(5))
                    await gauge.leave()
                }
            }
        }
        try await g.waitForAll()
    }
    #expect(await gauge.peak <= 4)
    #expect(await gauge.total == 60)
}

@Test func respectsPacketRate() async throws {
    let courier = Courier(politeness: Politeness(maxConcurrent: 64, packetsPerSecond: 100))
    let run = UUID()
    let start = ContinuousClock.now
    try await withThrowingTaskGroup(of: Void.self) { g in
        for i in 0..<51 { g.addTask { try await courier.send(entry(i), run: run) { } } }
        try await g.waitForAll()
    }
    // 51 sends at 100/s need at least 50 intervals of 10 ms.
    #expect(ContinuousClock.now - start >= .milliseconds(480))
}

@Test func logIsCompleteAndPerRun() async throws {
    let courier = Courier(politeness: Politeness(maxConcurrent: 16, packetsPerSecond: 10_000))
    let a = UUID(), b = UUID()
    try await withThrowingTaskGroup(of: Void.self) { g in
        for i in 0..<30 { g.addTask { try await courier.send(entry(i), run: a) { } } }
        for i in 0..<7 { g.addTask { try await courier.send(entry(i), run: b) { } } }
        try await g.waitForAll()
    }
    #expect(await courier.takeLog(for: a).count == 30)
    #expect(await courier.takeLog(for: b).count == 7)
    #expect(await courier.takeLog(for: a).isEmpty)   // taken means gone
}

@Test func cancelledWaitersSendNothing() async throws {
    let courier = Courier(politeness: Politeness(maxConcurrent: 1, packetsPerSecond: 10_000))
    let gauge = Gauge()
    let run = UUID()
    // Hold the only permit long enough for the others to queue, then cancel them.
    let holder = Task { try await courier.send(entry(0), run: run) { try await Task.sleep(for: .milliseconds(300)) } }
    try await Task.sleep(for: .milliseconds(20))
    let queued = (1...10).map { i in
        Task { try await courier.send(entry(i), run: run) { await gauge.enter() } }
    }
    try await Task.sleep(for: .milliseconds(20))
    queued.forEach { $0.cancel() }
    for t in queued { _ = try? await t.value }
    _ = try? await holder.value

    #expect(await gauge.total == 0)                      // nothing queued ever ran
    #expect(await courier.takeLog(for: run).count == 1)  // only the holder was logged
}

@Test func queueTimeIsNotLatency() async throws {
    // One permit, and the first send holds it for 200 ms. The second send's measured time,
    // taken inside its operation, must not include that wait.
    let courier = Courier(politeness: Politeness(maxConcurrent: 1, packetsPerSecond: 10_000))
    let run = UUID()
    let first = Task { try await courier.send(entry(0), run: run) { try await Task.sleep(for: .milliseconds(200)) } }
    try await Task.sleep(for: .milliseconds(10))
    let measured = try await courier.send(entry(1), run: run) { () async throws -> Duration in
        let t0 = ContinuousClock.now
        try await Task.sleep(for: .milliseconds(5))
        return ContinuousClock.now - t0
    }
    _ = try await first.value
    #expect(measured < .milliseconds(100))
}

@Test func labModeRaisesLimits() async {
    let courier = Courier()
    #expect(await courier.politeness == .standard)
    await courier.setPoliteness(.lab)
    #expect(await courier.politeness.maxConcurrent > Politeness.standard.maxConcurrent)
}

@Test func activityLogRoundTrips() throws {
    let entries = (0..<500).map(entry)
    let blob = try ActivityLogCodec.encode(entries)
    let back = try ActivityLogCodec.decode(blob)
    #expect(back.count == 500)
    #expect(back.map(\.destination) == entries.map(\.destination))
    #expect(blob.count < 500 * 40)   // compressed well below raw NDJSON size
}
