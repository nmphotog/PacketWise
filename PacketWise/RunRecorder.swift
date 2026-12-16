import Foundation
import SwiftData
import UIKit
import PacketCore
import PacketNet
import PacketStore

/// Saves every finished tool run into History: parameters, results, the compressed activity log,
/// the network as it was, and the run's SHA-256. Workflow is optional; recording is not.
@MainActor
enum RunRecorder {
    static weak var host: StoreHost?
    private static var unlockObserver: NSObjectProtocol?

    static let keepDays = 90
    static let keepRuns = 500

    static func save<P: Encodable, O: Encodable>(
        tool: ToolKind, target: String, startedAt: Date, runID: UUID,
        cancelled: Bool = false, error: String? = nil,
        parameters: P, output: O, log taken: [ActivityEntry]? = nil, hosts: [HostObservation] = []
    ) async {
        guard let host else { return }
        let entries: [ActivityEntry]
        if let taken { entries = taken } else { entries = await Courier.shared.takeLog(for: runID) }
        let snapshot = await NetworkSnapshot.current()

        let run = Run(tool: tool, target: target, payloadVersion: 1, parametersJSON: encode(parameters),
                      context: context(snapshot), deviceName: UIDevice.current.name, appVersion: appVersion)
        run.startedAt = startedAt
        run.endedAt = .now
        run.status = error != nil ? .failed : (cancelled ? .cancelled : .completed)
        run.errorText = error
        run.outputJSON = encode(output)
        run.activityLog = try? ActivityLogCodec.encode(entries)
        run.packetsSent = entries.count
        run.bytesSent = entries.reduce(0) { $0 + $1.bytes }
        run.hosts = hosts
        RunIntegrity.seal(run)   // filing isn't covered by the digest, so the site can be set after

        let ctx = host.container.mainContext
        run.site = ActiveSite.siteForNewRun(ctx)
        ctx.insert(run)
        prune(ctx)
        persist(ctx)
    }

    /// Keeps a run if it's from the last 90 days or among the newest 500; deletions are erased at next launch.
    private static func prune(_ ctx: ModelContext) {
        var d = FetchDescriptor<Run>(sortBy: [SortDescriptor(\.startedAt, order: .reverse)])
        d.fetchOffset = keepRuns
        let cutoff = Calendar.current.date(byAdding: .day, value: -keepDays, to: .now) ?? .distantPast
        guard let older = try? ctx.fetch(d) else { return }
        let doomed = older.filter { $0.startedAt < cutoff }
        guard !doomed.isEmpty else { return }
        doomed.forEach(ctx.delete)
        host?.noteDeletions()
    }

    /// The store is unreadable while the phone is locked (Complete protection). If a save lands
    /// then, it waits in memory and goes through as soon as the phone unlocks.
    private static func persist(_ ctx: ModelContext) {
        do {
            try ctx.save()
        } catch {
            guard unlockObserver == nil else { return }
            unlockObserver = NotificationCenter.default.addObserver(
                forName: UIApplication.protectedDataDidBecomeAvailableNotification, object: nil, queue: .main
            ) { _ in
                MainActor.assumeIsolated {
                    if let o = unlockObserver { NotificationCenter.default.removeObserver(o) }
                    unlockObserver = nil
                    if let ctx = host?.container.mainContext { persist(ctx) }
                }
            }
        }
    }

    private static func encode<T: Encodable>(_ value: T) -> Data {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys]
        e.dateEncodingStrategy = .iso8601
        return (try? e.encode(value)) ?? Data("{}".utf8)
    }

    private static func context(_ s: NetworkSnapshot) -> NetworkContext {
        NetworkContext(interfaceName: s.ipv4?.name,
                       ipv4Address: s.ipv4.map { IPv4.string($0.address) },
                       ipv4PrefixLength: s.ipv4?.prefixLength,
                       ipv6Addresses: s.ipv6.map(\.address),
                       gateway: s.gateways.first,
                       dnsServers: s.dnsServers)
    }

    private static var appVersion: String {
        let info = Bundle.main.infoDictionary ?? [:]
        let v = info["CFBundleShortVersionString"] as? String ?? "?"
        let commit = info["PWCommitID"] as? String ?? "?"
        let count = info["PWCommitCount"] as? String ?? (info["CFBundleVersion"] as? String ?? "?")
        return "\(v) (\(commit).\(count))"
    }
}

// MARK: - Payloads (version 1). Plain Codable mirrors of each tool's results; old runs decode forever.

enum Payload {
    static func ms(_ d: Duration) -> Double { Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15 }

    struct Record: Codable { var name: String; var type: String; var ttl: UInt32; var data: String
        init(_ r: DNSRecord) { name = r.name; type = r.typeLabel; ttl = r.ttl; data = r.data.text }
    }

    struct DiscoverParams: Codable { var subnet: String; var followUp: String }
    struct DiscoverHost: Codable {
        var address: String; var name: String?; var bonjourName: String?; var netbiosName: String?
        var workgroup: String?; var mac: String?; var services: [String]; var latencyMs: Double?
        var foundBy: String?; var thisDevice: Bool
        var ttl: Int? = nil
    }
    struct DiscoverOutput: Codable { var hosts: [DiscoverHost]; var summary: String }

    struct PingParams: Codable { var payloadSize: Int; var ttl: Int?; var dontFragment: Bool
        var intervalMs: Double; var timeoutMs: Double; var count: Int? }
    struct PingReplyOut: Codable { var seq: Int; var rttMs: Double?; var ttl: Int?; var ipID: UInt16?; var from: String?; var problem: String? }
    struct PingOutput: Codable { var replies: [PingReplyOut]; var sent: Int; var received: Int
        var minMs: Double?; var avgMs: Double?; var maxMs: Double?; var jitterMs: Double?; var lossPercent: Double
        /// Set by a path-MTU search: the MTU found, and in words how too-big packets were treated.
        var pathMTU: Int? = nil; var mtuVerdict: String? = nil }

    struct TraceParams: Codable { var mode: String; var tcpPort: UInt16; var udpBasePort: UInt16
        var firstHop: Int; var maxHops: Int; var probesPerHop: Int; var timeoutMs: Double }
    struct TraceProbeOut: Codable { var kind: String; var address: String?; var rttMs: Double?; var detail: String? }
    struct TraceHopOut: Codable { var ttl: Int; var probes: [TraceProbeOut] }
    struct TraceOutput: Codable { var resolved: String?; var hops: [TraceHopOut]; var names: [String: String]; var origins: [String: String]? = nil }

    struct PortsParams: Codable { var ports: [UInt16]; var timeoutSeconds: Int }
    struct PortRow: Codable { var port: UInt16; var service: String?; var outcome: String; var rttMs: Double?; var rejectCode: UInt8? }
    struct PortsOutput: Codable { var rows: [PortRow] }

    struct WhoisParams: Codable { var query: String; var kind: String }
    struct TimeParams: Codable { var servers: [String] }
    struct WakeParams: Codable { var mac: String; var destination: String; var port: UInt16; var packets: Int }
    struct WakeOutput: Codable { var sent: Int; var interface: String?; var error: String? }
    struct IdentifyParams: Codable { var target: String; var ports: [UInt16] }
    /// The client certificate is recorded by its subject only.
    struct TLSParams: Codable { var host: String; var port: UInt16; var serverName: String?; var clientCertificate: String? }
    /// Secret header values are redacted and the body is kept only as a size.
    struct HTTPParams: Codable { var url: String; var method: String; var headers: [HTTPHeader]; var bodyBytes: Int
        var followRedirects: Bool; var ignoreCertificateErrors: Bool }

    struct DNSParams: Codable { var name: String; var type: String; var servers: [String]; var forceTCP: Bool; var recursionDesired: Bool }
    struct DNSServerOut: Codable { var server: String; var rcode: String?; var flags: [String]; var rttMs: Double?
        var records: [Record]; var error: String? }
    struct DNSOutput: Codable { var servers: [DNSServerOut] }
}

extension Payload.TraceProbeOut {
    init(_ p: TraceProbe) {
        switch p {
        case .router(let a, let r): self.init(kind: "router", address: a, rttMs: r, detail: nil)
        case .destination(let a, let r, let d): self.init(kind: "destination", address: a, rttMs: r, detail: d)
        case .unreachable(let a, let r, let c): self.init(kind: "unreachable", address: a, rttMs: r, detail: "code \(c)")
        case .timeout: self.init(kind: "timeout", address: nil, rttMs: nil, detail: nil)
        }
    }
}
