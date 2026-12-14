import Foundation
import SwiftData

/// Something the user must be told about the saved data, shown once at launch.
public struct StoreNotice: Identifiable, Sendable {
    public let id = UUID()
    public let message: String
}

/// Opens the PacketWise database. It never deletes it.
///
/// 1. Open `Application Support/PacketWise/PacketWise.store` (local only, no CloudKit).
/// 2. If that fails, move the store and its -wal/-shm files into a dated
///    "Unreadable …" folder beside it, start a fresh store, and say so.
/// 3. If even that fails, run in memory so the tools still work, and say so.
public enum StoreLoader {
    public static let fileName = "PacketWise.store"

    /// The app's store in Application Support.
    public static func load() -> (container: ModelContainer, notice: StoreNotice?) {
        do {
            return load(at: try storeURL())
        } catch {
            return (inMemory(), StoreNotice(message:
                "PacketWise couldn't create its data store, so nothing will be saved this session. "
                + "Details: \(error.localizedDescription)"))
        }
    }

    /// Any store file (tests use a temporary one).
    public static func load(at url: URL) -> (container: ModelContainer, notice: StoreNotice?) {
        do {
            do {
                return (try open(at: url), nil)
            } catch {
                let keptIn = try moveAside(url)
                let fresh = try open(at: url)
                return (fresh, StoreNotice(message:
                    "PacketWise couldn't open its saved data, so it started a fresh store. "
                    + "The old data was kept on this device, not deleted (folder \"\(keptIn.lastPathComponent)\"). "
                    + "Details: \(error.localizedDescription)"))
            }
        } catch {
            return (inMemory(), StoreNotice(message:
                "PacketWise couldn't create its data store, so nothing will be saved this session. "
                + "Details: \(error.localizedDescription)"))
        }
    }

    public static func storeURL() throws -> URL {
        let fm = FileManager.default
        let base = try fm.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        let dir = base.appendingPathComponent("PacketWise", isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent(fileName)
    }

    public static func open(at url: URL) throws -> ModelContainer {
        let schema = Schema(versionedSchema: PacketWiseSchemaV1.self)
        let config = ModelConfiguration(schema: schema, url: url, cloudKitDatabase: .none)
        return try ModelContainer(for: schema, migrationPlan: PacketWiseMigrationPlan.self, configurations: config)
    }

    /// Moves the store and its -wal/-shm siblings into a new dated folder next to it. Nothing is deleted.
    public static func moveAside(_ url: URL) throws -> URL {
        let fm = FileManager.default
        let stamp = ISO8601DateFormatter().string(from: .now).replacingOccurrences(of: ":", with: "-")
        let dest = url.deletingLastPathComponent().appendingPathComponent("Unreadable \(stamp)", isDirectory: true)
        try fm.createDirectory(at: dest, withIntermediateDirectories: true)
        for suffix in ["", "-wal", "-shm"] {
            let file = URL(fileURLWithPath: url.path + suffix)
            if fm.fileExists(atPath: file.path) {
                try fm.moveItem(at: file, to: dest.appendingPathComponent(file.lastPathComponent))
            }
        }
        return dest
    }

    private static func inMemory() -> ModelContainer {
        let schema = Schema(versionedSchema: PacketWiseSchemaV1.self)
        let config = ModelConfiguration(schema: schema, isStoredInMemoryOnly: true)
        do {
            return try ModelContainer(for: schema, configurations: config)
        } catch {
            fatalError("PacketWise: even an in-memory store failed to open: \(error)")
        }
    }
}
