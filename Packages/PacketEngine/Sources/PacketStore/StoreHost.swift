import Foundation
import Observation
import SwiftData

/// Holds the app's open store and replaces it when the data is erased.
///
/// Erasing swaps in a container on a new file; the old container, and with it the last open
/// handle on the old file, is released when the screens let go of it.
@MainActor @Observable
public final class StoreHost {
    public private(set) var container: ModelContainer
    public var notice: StoreNotice?
    /// Bumped on every swap; screens use it as an identity so they rebuild on the new container.
    public private(set) var generation = 0
    private let url: URL?

    public init() {
        let loaded = StoreLoader.load()
        container = loaded.container
        notice = loaded.notice
        url = try? StoreLoader.storeURL()
        if let dir = url?.deletingLastPathComponent() {
            StoreMaintenance.applyProtection(to: dir)
            if !UserDefaults.standard.bool(forKey: Self.backupsKey) {
                try? StoreMaintenance.setIncludedInBackups(false, folder: dir)
            }
        }
    }

    /// Tests: a store at a given file.
    public init(url: URL) {
        let loaded = StoreLoader.load(at: url)
        container = loaded.container
        notice = loaded.notice
        self.url = url
    }

    public static let backupsKey = "includeHistoryInBackups"

    public var includedInBackups: Bool {
        get { url.map { StoreMaintenance.isIncludedInBackups(folder: $0.deletingLastPathComponent()) } ?? false }
        set {
            UserDefaults.standard.set(newValue, forKey: Self.backupsKey)
            if let dir = url?.deletingLastPathComponent() { try? StoreMaintenance.setIncludedInBackups(newValue, folder: dir) }
        }
    }

    /// Wipe all history: delete the store file (iOS destroys its key) and start a fresh, empty one.
    public func wipeAll() throws {
        guard let url else { return }
        try container.mainContext.save()
        try StoreMaintenance.deleteEverything(storeURL: url)
        try reopen(url)
    }

    /// After deletions: rewrite the kept data into a new file so the deleted rows leave with the old one.
    public func eraseDeleted() throws {
        guard let url else { return }
        try container.mainContext.save()
        try StoreMaintenance.rebuild(storeURL: url)
        try reopen(url)
    }

    private func reopen(_ url: URL) throws {
        container = try StoreLoader.open(at: url)
        generation += 1
    }
}
