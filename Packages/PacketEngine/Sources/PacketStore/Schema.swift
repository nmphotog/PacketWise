import Foundation
import SwiftData

// MARK: - Current names (point at the newest schema; screens use these)

public typealias Site = PacketWiseSchemaV2.Site
public typealias Run = PacketWiseSchemaV2.Run
public typealias HostObservation = PacketWiseSchemaV2.HostObservation
public typealias ExportRecord = PacketWiseSchemaV2.ExportRecord

// MARK: - Migration plan (each new version adds a stage here)

public enum PacketWiseMigrationPlan: SchemaMigrationPlan {
    public static var schemas: [any VersionedSchema.Type] { [PacketWiseSchemaV1.self, PacketWiseSchemaV2.self] }
    public static var stages: [MigrationStage] {
        [.lightweight(fromVersion: PacketWiseSchemaV1.self, toVersion: PacketWiseSchemaV2.self)]   // adds Run.sha256
    }
}

/// The newest schema; the loader opens stores with it.
public typealias PacketWiseSchema = PacketWiseSchemaV2

public typealias ToolKind = PacketWiseSchemaV2.ToolKind
public typealias RunStatus = PacketWiseSchemaV2.RunStatus
public typealias NetworkContext = PacketWiseSchemaV2.NetworkContext
public typealias HostName = PacketWiseSchemaV2.HostName
public typealias ExportFile = PacketWiseSchemaV2.ExportFile
