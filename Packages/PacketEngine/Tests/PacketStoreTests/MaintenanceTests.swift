import Foundation
import SwiftData
import Testing
@testable import PacketStore

private func tempStore() throws -> URL {
    let d = FileManager.default.temporaryDirectory.appendingPathComponent("PWMaint-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
    return d.appendingPathComponent(StoreLoader.fileName)
}

/// Every byte PacketWise keeps for this store: the file and its -wal.
private func storeBytes(_ url: URL) -> Data {
    var all = Data()
    for s in ["", "-wal"] { all += (try? Data(contentsOf: URL(fileURLWithPath: url.path + s))) ?? Data() }
    return all
}

private func makeRun(_ target: String, site: Site? = nil) -> Run {
    let r = Run(tool: .ping, target: target, payloadVersion: 1, parametersJSON: Data(#"{"count":4}"#.utf8),
                context: .init(gateway: "192.0.2.1"), deviceName: "t", appVersion: "t", site: site)
    r.outputJSON = Data(#"{"loss":0}"#.utf8)
    r.activityLog = Data("{\"proto\":\"icmp\"}\n".utf8)
    return r
}

@MainActor @Test func integritySealsAndCatchesChanges() throws {
    let host = StoreHost(url: try tempStore())
    let ctx = host.container.mainContext
    let run = makeRun("192.0.2.1")
    ctx.insert(run)
    #expect(RunIntegrity.check(run) == .unsealed)
    RunIntegrity.seal(run)
    try ctx.save()
    #expect(RunIntegrity.check(run) == .matches)
    #expect(run.sha256?.count == 64)

    run.notes = "annotations don't break the seal"
    #expect(RunIntegrity.check(run) == .matches)

    run.outputJSON = Data(#"{"loss":100}"#.utf8)
    #expect(RunIntegrity.check(run) == .mismatch)

    // Absent and empty are different.
    let a = RunIntegrity.digest(tool: "ping", target: "x", startedAt: .distantPast, parameters: Data(), output: nil, activityLog: nil)
    let b = RunIntegrity.digest(tool: "ping", target: "x", startedAt: .distantPast, parameters: Data(), output: Data(), activityLog: nil)
    #expect(a != b)
}

@MainActor @Test func eraseDeletedLeavesNoTraceInTheNewFile() throws {
    let url = try tempStore()
    let host = StoreHost(url: url)
    let ctx = host.container.mainContext
    let keep = makeRun("keep.example")
    let doomed = Site(name: "SITE-MARKER-7f3a")
    ctx.insert(keep); ctx.insert(doomed)
    ctx.insert(makeRun("RUN-MARKER-91c2", site: doomed))
    try ctx.save()
    #expect(storeBytes(url).range(of: Data("SITE-MARKER-7f3a".utf8)) != nil)

    for r in try ctx.fetch(FetchDescriptor<Run>()) where r.site?.name == "SITE-MARKER-7f3a" { ctx.delete(r) }
    ctx.delete(doomed)
    try ctx.save()
    let oldInode = try FileManager.default.attributesOfItem(atPath: url.path)[.systemFileNumber] as? Int

    try host.eraseDeleted()

    let bytes = storeBytes(url)
    #expect(bytes.range(of: Data("SITE-MARKER-7f3a".utf8)) == nil)
    #expect(bytes.range(of: Data("RUN-MARKER-91c2".utf8)) == nil)
    let newInode = try FileManager.default.attributesOfItem(atPath: url.path)[.systemFileNumber] as? Int
    #expect(oldInode != newInode)   // a new file, so a new key on iOS
    #expect(host.generation == 1)
    let runs = try host.container.mainContext.fetch(FetchDescriptor<Run>())
    #expect(runs.map(\.target) == ["keep.example"])
}

@MainActor @Test func wipeAllStartsEmpty() throws {
    let url = try tempStore()
    let host = StoreHost(url: url)
    host.container.mainContext.insert(makeRun("192.0.2.9"))
    try host.container.mainContext.save()
    let aside = url.deletingLastPathComponent().appendingPathComponent("Unreadable 2026", isDirectory: true)
    try FileManager.default.createDirectory(at: aside, withIntermediateDirectories: true)

    try host.wipeAll()

    #expect(try host.container.mainContext.fetch(FetchDescriptor<Run>()).isEmpty)
    #expect(!FileManager.default.fileExists(atPath: aside.path))
    host.container.mainContext.insert(Site(name: "after wipe"))
    try host.container.mainContext.save()
}

@Test func backupFlagRoundTrips() throws {
    let dir = try tempStore().deletingLastPathComponent()
    #expect(StoreMaintenance.isIncludedInBackups(folder: dir))
    try StoreMaintenance.setIncludedInBackups(false, folder: dir)
    #expect(!StoreMaintenance.isIncludedInBackups(folder: dir))
    try StoreMaintenance.setIncludedInBackups(true, folder: dir)
    #expect(StoreMaintenance.isIncludedInBackups(folder: dir))
}
