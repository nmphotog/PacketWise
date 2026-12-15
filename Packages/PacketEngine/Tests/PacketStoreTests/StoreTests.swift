import Foundation
import SwiftData
import Testing
@testable import PacketStore

/// The V1 fixture lives in the repo (Fixtures/V1) and must open with every future schema.
/// First run creates it from `populate`; commit the result. After that it's only ever copied, never written.
private let fixtureDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .appendingPathComponent("Fixtures/V1", isDirectory: true)
private let storeFiles = ["PacketWise.store", "PacketWise.store-wal", "PacketWise.store-shm"]

private func tempDir() throws -> URL {
    let d = FileManager.default.temporaryDirectory.appendingPathComponent("PacketStoreTests-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
    return d
}

@MainActor private func populate(_ context: ModelContext) throws {
    let site = Site(name: "Fixture Site", notes: "V1 fixture")
    context.insert(site)

    let ctx = PacketWiseSchemaV1.NetworkContext(interfaceName: "en0", ipv4Address: "192.0.2.10", ipv4PrefixLength: 24,
                                                ipv6Addresses: ["2001:db8::10"], gateway: "192.0.2.1",
                                                dnsServers: ["192.0.2.53"], publicIP: "198.51.100.7", asn: "AS64500")
    let run = Run(tool: .discovery, target: "192.0.2.0/24", payloadVersion: 1, parametersJSON: Data(#"{"ports":[80,443]}"#.utf8),
                  context: ctx, deviceName: "Fixture iPhone", appVersion: "0.1", site: site)
    run.notes = "customer says it drops at 2 pm"
    run.status = .completed
    run.endedAt = run.startedAt.addingTimeInterval(12)
    run.outputJSON = Data(#"{"found":2}"#.utf8)
    run.activityLog = Data("{\"proto\":\"tcp\",\"dst\":\"192.0.2.1\",\"port\":80}\n".utf8)
    run.packetsSent = 508; run.bytesSent = 32512
    context.insert(run)

    let h1 = HostObservation(address: "192.0.2.1", family: 4,
                             names: [.init(name: "gateway.example", source: .dns)], services: ["tcp/443"], latencyMs: 1.2)
    let h2 = HostObservation(address: "2001:db8::1", family: 6,
                             names: [.init(name: "printer", source: .bonjour)], services: ["_ipp._tcp"], latencyMs: 2.5)
    run.hosts = [h1, h2]

    context.insert(ExportRecord(format: "json", runIDs: [run.id],
                                files: [.init(name: "run.json", sha256: String(repeating: "0", count: 64), bytes: 128)]))
    try context.save()
}

@MainActor @Test func fixtureV1OpensAndReadsBack() throws {
    let fm = FileManager.default
    if !fm.fileExists(atPath: fixtureDir.appendingPathComponent(storeFiles[0]).path) {
        // One-time creation: build the store in a temp folder, then copy its files into the repo.
        let work = try tempDir()
        do {
            let container = try StoreLoader.open(at: work.appendingPathComponent(StoreLoader.fileName))
            try populate(container.mainContext)
        }
        try fm.createDirectory(at: fixtureDir, withIntermediateDirectories: true)
        for f in storeFiles where fm.fileExists(atPath: work.appendingPathComponent(f).path) {
            try fm.copyItem(at: work.appendingPathComponent(f), to: fixtureDir.appendingPathComponent(f))
        }
    }

    // Every run: copy the fixture to a temp folder (never open the repo copy) and read it with the current schema.
    let work = try tempDir()
    for f in storeFiles where fm.fileExists(atPath: fixtureDir.appendingPathComponent(f).path) {
        try fm.copyItem(at: fixtureDir.appendingPathComponent(f), to: work.appendingPathComponent(f))
    }
    let container = try StoreLoader.open(at: work.appendingPathComponent(StoreLoader.fileName))
    let ctx = container.mainContext

    let sites = try ctx.fetch(FetchDescriptor<Site>())
    #expect(sites.map(\.name) == ["Fixture Site"])

    let runs = try ctx.fetch(FetchDescriptor<Run>())
    try #require(runs.count == 1)
    let run = runs[0]
    #expect(run.tool == .discovery)
    #expect(run.status == .completed)
    #expect(run.notes == "customer says it drops at 2 pm")
    #expect(run.context.gateway == "192.0.2.1")
    #expect(run.context.ipv6Addresses == ["2001:db8::10"])
    #expect(run.site?.name == "Fixture Site")
    #expect(run.packetsSent == 508)
    #expect(run.activityLog != nil)
    #expect(Set(run.hosts.map(\.address)) == ["192.0.2.1", "2001:db8::1"])
    #expect(run.hosts.first { $0.family == 6 }?.names.first?.source == .bonjour)

    #expect(run.sha256 == nil)   // V1 had no checksum; migration leaves it unset ("unsealed")

    let exports = try ctx.fetch(FetchDescriptor<ExportRecord>())
    #expect(exports.first?.files.first?.sha256.count == 64)
}

@MainActor @Test func unreadableStoreIsMovedAsideNotDeleted() throws {
    let work = try tempDir()
    let url = work.appendingPathComponent(StoreLoader.fileName)
    let garbage = Data("this is not a database".utf8)
    try garbage.write(to: url)

    let (container, notice) = StoreLoader.load(at: url)
    #expect(notice != nil)

    let kept = try FileManager.default.contentsOfDirectory(at: work, includingPropertiesForKeys: nil)
        .filter { $0.lastPathComponent.hasPrefix("Unreadable ") }
    try #require(kept.count == 1)
    #expect(try Data(contentsOf: kept[0].appendingPathComponent(StoreLoader.fileName)) == garbage)

    // The fresh store works.
    container.mainContext.insert(Site(name: "after recovery"))
    try container.mainContext.save()
    #expect(try container.mainContext.fetch(FetchDescriptor<Site>()).count == 1)
}

@MainActor @Test func deletingSiteKeepsItsRuns() throws {
    let work = try tempDir()
    let container = try StoreLoader.open(at: work.appendingPathComponent(StoreLoader.fileName))
    let ctx = container.mainContext
    let site = Site(name: "Doomed")
    ctx.insert(site)
    let run = Run(tool: .ping, target: "192.0.2.1", payloadVersion: 1, parametersJSON: Data("{}".utf8),
                  context: .init(), deviceName: "t", appVersion: "t", site: site)
    ctx.insert(run)
    try ctx.save()

    ctx.delete(site)
    try ctx.save()
    let runs = try ctx.fetch(FetchDescriptor<Run>())
    #expect(runs.count == 1)
    #expect(runs.first?.site == nil)
}
