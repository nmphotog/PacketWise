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

public enum PacketWiseSchemaV1: VersionedSchema {
    public static let versionIdentifier = Schema.Version(1, 0, 0)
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

    // MARK: Stored value types (frozen with V1)

    public enum ToolKind: String, Codable, CaseIterable {
        case discovery, ping, ports, dns, trace, whois, tls, identify, calculator, unknown
    }

    public enum RunStatus: String, Codable {
        case running, completed, cancelled, failed
    }

    public struct NetworkContext: Codable, Hashable {
        public var interfaceName: String?
        public var ipv4Address: String?
        public var ipv4PrefixLength: Int?
        public var ipv6Addresses: [String] = []
        public var gateway: String?
        public var dnsServers: [String] = []
        public var publicIP: String?
        public var asn: String?

        public init(interfaceName: String? = nil, ipv4Address: String? = nil, ipv4PrefixLength: Int? = nil,
                    ipv6Addresses: [String] = [], gateway: String? = nil, dnsServers: [String] = [],
                    publicIP: String? = nil, asn: String? = nil) {
            self.interfaceName = interfaceName; self.ipv4Address = ipv4Address
            self.ipv4PrefixLength = ipv4PrefixLength; self.ipv6Addresses = ipv6Addresses
            self.gateway = gateway; self.dnsServers = dnsServers; self.publicIP = publicIP; self.asn = asn
        }
    }

    public struct HostName: Codable, Hashable {
        public enum Source: String, Codable { case bonjour, netbios, dns, eui64, user }
        public var name: String
        public var source: Source

        public init(name: String, source: Source) { self.name = name; self.source = source }
    }

    public struct ExportFile: Codable, Hashable {
        public var name: String
        public var sha256: String                  // lowercase hex, as `sha256sum` prints it
        public var bytes: Int

        public init(name: String, sha256: String, bytes: Int) { self.name = name; self.sha256 = sha256; self.bytes = bytes }
    }
}

// MARK: - Current names (point at the newest schema; screens use these)

public typealias Site = PacketWiseSchemaV1.Site
public typealias Run = PacketWiseSchemaV1.Run
public typealias HostObservation = PacketWiseSchemaV1.HostObservation
public typealias ExportRecord = PacketWiseSchemaV1.ExportRecord

// MARK: - Migration plan (V1 only so far; each new version adds a stage here)

public enum PacketWiseMigrationPlan: SchemaMigrationPlan {
    public static var schemas: [any VersionedSchema.Type] { [PacketWiseSchemaV1.self] }
    public static var stages: [MigrationStage] { [] }
}
