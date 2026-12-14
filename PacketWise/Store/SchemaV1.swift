import Foundation
import SwiftData

// MARK: - PacketWise store, schema V1 (DESIGN_V1.md §4)
//
// Rules for this file:
// - Everything stored lives inside this versioned enum, including the small Codable structs.
//   They are frozen with V1: changing one means a V2 and a migration stage, never an edit here.
// - Enums are stored as raw strings so predicates and sorting stay simple; typed accessors wrap them.
// - Payloads (tool parameters/output) are versioned JSON, so old runs decode forever.
// - Deleting a Site never deletes its runs; they become Unfiled.

enum PacketWiseSchemaV1: VersionedSchema {
    static let versionIdentifier = Schema.Version(1, 0, 0)
    static var models: [any PersistentModel.Type] {
        [Site.self, Run.self, HostObservation.self, ExportRecord.self]
    }

    // MARK: Site (optional; workflow users only)

    @Model final class Site {
        @Attribute(.unique) var id: UUID
        var name: String
        var notes: String
        var createdAt: Date
        @Relationship(deleteRule: .nullify, inverse: \Run.site) var runs: [Run] = []

        init(name: String, notes: String = "") {
            id = UUID(); self.name = name; self.notes = notes; createdAt = .now
        }
    }

    // MARK: Run (one execution of one tool)

    @Model final class Run {
        #Index<Run>([\.startedAt], [\.toolRaw])

        @Attribute(.unique) var id: UUID
        var toolRaw: String                 // ToolKind
        var target: String                  // what the user aimed at: host, prefix, name…
        var startedAt: Date
        var endedAt: Date?
        var statusRaw: String               // RunStatus
        var errorText: String?
        var notes: String = ""            // free text: "customer says it drops at 2 pm"

        var payloadVersion: Int             // version of the JSON below
        var parametersJSON: Data
        @Attribute(.externalStorage) var outputJSON: Data?

        var context: NetworkContext         // the network as it was when the run started

        var site: Site?
        var runbookRunID: UUID?             // reserved for Phase 2 runbooks
        var deviceName: String
        var appVersion: String

        @Attribute(.externalStorage) var activityLog: Data?   // compressed NDJSON, one line per thing sent
        var packetsSent: Int
        var bytesSent: Int

        @Relationship(deleteRule: .cascade, inverse: \HostObservation.run) var hosts: [HostObservation] = []

        init(tool: ToolKind, target: String, payloadVersion: Int, parametersJSON: Data,
             context: NetworkContext, deviceName: String, appVersion: String, site: Site? = nil) {
            id = UUID(); toolRaw = tool.rawValue; self.target = target
            startedAt = .now; statusRaw = RunStatus.running.rawValue
            self.payloadVersion = payloadVersion; self.parametersJSON = parametersJSON
            self.context = context; self.deviceName = deviceName; self.appVersion = appVersion
            self.site = site; packetsSent = 0; bytesSent = 0
        }

        var tool: ToolKind { ToolKind(rawValue: toolRaw) ?? .unknown }
        var status: RunStatus {
            get { RunStatus(rawValue: statusRaw) ?? .failed }
            set { statusRaw = newValue.rawValue }
        }
    }

    // MARK: HostObservation (discovery runs only; an entity because we diff hosts across runs)

    @Model final class HostObservation {
        #Index<HostObservation>([\.address])

        var run: Run?
        var address: String                 // canonical text: "192.168.0.1" or compressed IPv6
        var family: Int                     // 4 or 6
        var names: [HostName]
        var services: [String]              // e.g. "_ssh._tcp", "tcp/443"
        var latencyMs: Double?
        var seenAt: Date

        init(address: String, family: Int, names: [HostName] = [], services: [String] = [], latencyMs: Double? = nil) {
            self.address = address; self.family = family; self.names = names
            self.services = services; self.latencyMs = latencyMs; seenAt = .now
        }
    }

    // MARK: ExportRecord (every export keeps its SHA-256 manifest)

    @Model final class ExportRecord {
        @Attribute(.unique) var id: UUID
        var createdAt: Date
        var format: String                  // "json", "csv", "pdf"
        var runIDs: [UUID]
        var files: [ExportFile]

        init(format: String, runIDs: [UUID], files: [ExportFile]) {
            id = UUID(); createdAt = .now; self.format = format; self.runIDs = runIDs; self.files = files
        }
    }

    // MARK: Stored value types (frozen with V1)

    enum ToolKind: String, Codable, CaseIterable {
        case discovery, ping, ports, dns, trace, whois, tls, identify, calculator, unknown
    }

    enum RunStatus: String, Codable {
        case running, completed, cancelled, failed
    }

    struct NetworkContext: Codable, Hashable {
        var interfaceName: String?
        var ipv4Address: String?
        var ipv4PrefixLength: Int?
        var ipv6Addresses: [String] = []
        var gateway: String?
        var dnsServers: [String] = []
        var publicIP: String?
        var asn: String?
    }

    struct HostName: Codable, Hashable {
        enum Source: String, Codable { case bonjour, netbios, dns, eui64, user }
        var name: String
        var source: Source
    }

    struct ExportFile: Codable, Hashable {
        var name: String
        var sha256: String                  // lowercase hex, as `sha256sum` prints it
        var bytes: Int
    }
}

// MARK: - Current names (point at the newest schema; screens use these)

typealias Site = PacketWiseSchemaV1.Site
typealias Run = PacketWiseSchemaV1.Run
typealias HostObservation = PacketWiseSchemaV1.HostObservation
typealias ExportRecord = PacketWiseSchemaV1.ExportRecord

// MARK: - Migration plan (V1 only so far; each new version adds a stage here)

enum PacketWiseMigrationPlan: SchemaMigrationPlan {
    static var schemas: [any VersionedSchema.Type] { [PacketWiseSchemaV1.self] }
    static var stages: [MigrationStage] { [] }
}
