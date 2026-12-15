import Foundation
import SwiftData

// MARK: - PacketWise store, schema V2
//
// V2 adds Run.sha256 (the run's integrity checksum). Everything else is V1's, unchanged;
// the stored value types are V1's own, reused by name. Lightweight migration from V1.
//
// Rules for this file:
// - Everything stored lives inside this versioned enum, including the small Codable structs.
//   They are frozen with V1: changing one means a V2 and a migration stage, never an edit here.
// - Enums are stored as raw strings so predicates and sorting stay simple; typed accessors wrap them.
// - Payloads (tool parameters/output) are versioned JSON, so old runs decode forever.
// - Deleting a Site never deletes its runs; they become Unfiled.

public enum PacketWiseSchemaV2: VersionedSchema {
    public static let versionIdentifier = Schema.Version(2, 0, 0)
    public static var models: [any PersistentModel.Type] {
        [Site.self, Run.self, HostObservation.self, ExportRecord.self]
    }

    // MARK: Site (optional; workflow users only)

    @Model public final class Site {
        @Attribute(.unique) public var id: UUID
        public var name: String
        public var notes: String
        public var createdAt: Date
        @Relationship(deleteRule: .nullify, inverse: \Run.site) public var runs: [Run] = []

        public init(name: String, notes: String = "") {
            id = UUID(); self.name = name; self.notes = notes; createdAt = .now
        }
    }

    // MARK: Run (one execution of one tool)

    @Model public final class Run {
        #Index<Run>([\.startedAt], [\.toolRaw])

        @Attribute(.unique) public var id: UUID
        public var toolRaw: String                 // ToolKind
        public var target: String                  // what the user aimed at: host, prefix, name…
        public var startedAt: Date
        public var endedAt: Date?
        public var statusRaw: String               // RunStatus
        public var errorText: String?
        public var notes: String = ""            // free text: "customer says it drops at 2 pm"

        public var payloadVersion: Int             // version of the JSON below
        public var parametersJSON: Data
        @Attribute(.externalStorage) public var outputJSON: Data?

        public var context: NetworkContext         // the network as it was when the run started

        public var site: Site?
        public var runbookRunID: UUID?             // reserved for Phase 2 runbooks
        public var deviceName: String
        public var appVersion: String

        @Attribute(.externalStorage) public var activityLog: Data?   // compressed NDJSON, one line per thing sent
        public var packetsSent: Int
        public var bytesSent: Int
        public var sha256: String?                 // RunIntegrity, set when the run finishes (V2)

        @Relationship(deleteRule: .cascade, inverse: \HostObservation.run) public var hosts: [HostObservation] = []

        public init(tool: ToolKind, target: String, payloadVersion: Int, parametersJSON: Data,
             context: NetworkContext, deviceName: String, appVersion: String, site: Site? = nil) {
            id = UUID(); toolRaw = tool.rawValue; self.target = target
            startedAt = .now; statusRaw = RunStatus.running.rawValue
            self.payloadVersion = payloadVersion; self.parametersJSON = parametersJSON
            self.context = context; self.deviceName = deviceName; self.appVersion = appVersion
            self.site = site; packetsSent = 0; bytesSent = 0
        }

        public var tool: ToolKind { ToolKind(rawValue: toolRaw) ?? .unknown }
        public var status: RunStatus {
            get { RunStatus(rawValue: statusRaw) ?? .failed }
            set { statusRaw = newValue.rawValue }
        }
    }

    // MARK: HostObservation (discovery runs only; an entity because we diff hosts across runs)

    @Model public final class HostObservation {
        #Index<HostObservation>([\.address])

        public var run: Run?
        public var address: String                 // canonical text: "192.168.0.1" or compressed IPv6
        public var family: Int                     // 4 or 6
        public var names: [HostName]
        public var services: [String]              // e.g. "_ssh._tcp", "tcp/443"
        public var latencyMs: Double?
        public var seenAt: Date

        public init(address: String, family: Int, names: [HostName] = [], services: [String] = [], latencyMs: Double? = nil) {
            self.address = address; self.family = family; self.names = names
            self.services = services; self.latencyMs = latencyMs; seenAt = .now
        }
    }

    // MARK: ExportRecord (every export keeps its SHA-256 manifest)

    @Model public final class ExportRecord {
        @Attribute(.unique) public var id: UUID
        public var createdAt: Date
        public var format: String                  // "json", "csv", "pdf"
        public var runIDs: [UUID]
        public var files: [ExportFile]

        public init(format: String, runIDs: [UUID], files: [ExportFile]) {
            id = UUID(); createdAt = .now; self.format = format; self.runIDs = runIDs; self.files = files
        }
    }

    // MARK: Stored value types (V1's, unchanged)

    public typealias ToolKind = PacketWiseSchemaV1.ToolKind
    public typealias RunStatus = PacketWiseSchemaV1.RunStatus
    public typealias NetworkContext = PacketWiseSchemaV1.NetworkContext
    public typealias HostName = PacketWiseSchemaV1.HostName
    public typealias ExportFile = PacketWiseSchemaV1.ExportFile
}
