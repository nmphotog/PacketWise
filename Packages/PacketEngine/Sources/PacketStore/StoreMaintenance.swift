import Foundation
import SQLite3

/// Protection, backups and erasing for the store's folder (PROJECT_BRIEF.md, data-at-rest policy).
///
/// How erasing works: iOS encrypts every file with its own key and destroys the key when the
/// file is deleted. So the store is never scrubbed in place. To erase, PacketWise writes the
/// data it is keeping into a brand-new file (`VACUUM INTO`), deletes the old file, and the old
/// file's key goes with it. Overwriting is pointless on flash, which moves writes around.
public enum StoreMaintenance {
    public enum MaintenanceError: Error, LocalizedError {
        case sqlite(String)
        public var errorDescription: String? { if case .sqlite(let m) = self { return "SQLite: \(m)" }; return nil }
    }

    static let sidecars = ["", "-wal", "-shm"]

    /// Complete protection: unreadable whenever the device is locked. New files in the folder inherit it.
    public static func applyProtection(to dir: URL) {
        #if os(iOS)
        let fm = FileManager.default
        let attrs: [FileAttributeKey: Any] = [.protectionKey: FileProtectionType.complete]
        try? fm.setAttributes(attrs, ofItemAtPath: dir.path)
        for f in (try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? [] {
            try? fm.setAttributes(attrs, ofItemAtPath: f.path)
        }
        #endif
    }

    /// Off by default: the folder is excluded from iCloud and computer backups until the user opts in.
    public static func setIncludedInBackups(_ included: Bool, folder dir: URL) throws {
        var values = URLResourceValues()
        values.isExcludedFromBackup = !included
        var url = dir
        try url.setResourceValues(values)
    }

    public static func isIncludedInBackups(folder dir: URL) -> Bool {
        (try? dir.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup) != true
    }

    /// Deletes the store, its -wal/-shm, and any "Unreadable …" folders the loader set aside.
    public static func deleteEverything(storeURL url: URL) throws {
        let fm = FileManager.default
        for s in sidecars {
            let f = URL(fileURLWithPath: url.path + s)
            if fm.fileExists(atPath: f.path) { try fm.removeItem(at: f) }
        }
        let dir = url.deletingLastPathComponent()
        for f in (try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? []
        where f.lastPathComponent.hasPrefix("Unreadable ") {
            try fm.removeItem(at: f)
        }
    }

    /// Copies the live data into a new file, deletes the old one, and puts the new one in its place.
    /// Everything already deleted stays in the old file, whose key iOS destroys with it.
    /// Save all contexts first. The caller opens a new container on the result.
    public static func rebuild(storeURL url: URL) throws {
        let fm = FileManager.default
        let fresh = url.deletingLastPathComponent().appendingPathComponent("rebuild-\(UUID().uuidString).store")
        var db: OpaquePointer?
        guard sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK else {
            let m = db.map { String(cString: sqlite3_errmsg($0)) } ?? "open failed"
            sqlite3_close(db)
            throw MaintenanceError.sqlite(m)
        }
        defer { sqlite3_close(db) }
        let escaped = fresh.path.replacingOccurrences(of: "'", with: "''")
        guard sqlite3_exec(db, "VACUUM INTO '\(escaped)'", nil, nil, nil) == SQLITE_OK else {
            let m = String(cString: sqlite3_errmsg(db))
            try? fm.removeItem(at: fresh)
            throw MaintenanceError.sqlite(m)
        }
        for s in sidecars {
            let f = URL(fileURLWithPath: url.path + s)
            if fm.fileExists(atPath: f.path) { try fm.removeItem(at: f) }
        }
        try fm.moveItem(at: fresh, to: url)
        applyProtection(to: url.deletingLastPathComponent())
    }
}
