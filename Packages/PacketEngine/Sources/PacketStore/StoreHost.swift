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
        // Deletions made last session (retention, swiped runs) are erased now, before the store opens.
        if UserDefaults.standard.bool(forKey: Self.eraseKey), let u = try? StoreLoader.storeURL(),
           FileManager.default.fileExists(atPath: u.path) {
            if (try? StoreMaintenance.rebuild(storeURL: u)) != nil {
                UserDefaults.standard.set(false, forKey: Self.eraseKey)
            }
        }
        let loaded = StoreLoader.load()
        container = loaded.container
        notice = loaded.notice
        url = try? StoreLoader.storeURL()
        if let dir = url?.deletingLastPathComponent() {
            StoreMaintenance.applyProtection(to: dir)
            if !UserDefaults.standard.bool(forKey: Self.backupsKey) {
                try? StoreMaintenance.setIncludedInBackups(false, folder: dir)
            }
            includedInBackups = StoreMaintenance.isIncludedInBackups(folder: dir)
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
    static let eraseKey = "eraseDeletedAtLaunch"

    /// Something was deleted without an immediate erase: rebuild the file at the next launch.
    public func noteDeletions() { UserDefaults.standard.set(true, forKey: Self.eraseKey) }

    /// Read from the folder's own flag at launch, so the switch always shows what iOS will do.
    public var includedInBackups = false {
        didSet {
            UserDefaults.standard.set(includedInBackups, forKey: Self.backupsKey)
            if let dir = url?.deletingLastPathComponent() { try? StoreMaintenance.setIncludedInBackups(includedInBackups, folder: dir) }
        }
    }

    /// Wipe all history: delete the store file (iOS destroys its key) and start a fresh, empty one.
    public func wipeAll() throws {
        guard let url else { return }
        try container.mainContext.save()
        try StoreMaintenance.deleteEverything(storeURL: url)
        UserDefaults.standard.set(false, forKey: Self.eraseKey)
        try reopen(url)
    }

    /// After deletions: rewrite the kept data into a new file so the deleted rows leave with the old one.
    public func eraseDeleted() throws {
        guard let url else { return }
        try container.mainContext.save()
        try StoreMaintenance.rebuild(storeURL: url)
        UserDefaults.standard.set(false, forKey: Self.eraseKey)
        try reopen(url)
    }

    private func reopen(_ url: URL) throws {
        container = try StoreLoader.open(at: url)
        generation += 1
    }
}
