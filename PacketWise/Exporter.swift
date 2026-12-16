import SwiftUI
import SwiftData
import CryptoKit
import PacketCore
import PacketNet
import PacketStore

// MARK: - Exports (DESIGN_V1 §6): JSON per run, CSV per tool, README, MANIFEST.sha256, zipped.

@MainActor
enum Exporter {
    struct Output {
        let zip: URL
        let zipSHA256: String
        let runs: Int
        let files: Int
        let changed: Int          // runs whose SHA-256 no longer matches (exported as they are, and flagged)
    }

    enum ExportError: LocalizedError {
        case nothing, zip(String)
        var errorDescription: String? {
            switch self {
            case .nothing: "There are no runs to export."
            case .zip(let s): "Couldn't make the zip file: \(s)"
            }
        }
    }

    static func export(_ input: [Run], title: String, context: ModelContext) throws -> Output {
        let runs = input.sorted { $0.startedAt < $1.startedAt }
        guard !runs.isEmpty else { throw ExportError.nothing }
        let fm = FileManager.default
        let base = fm.temporaryDirectory.appending(path: "Exports", directoryHint: .isDirectory)
        try? fm.removeItem(at: base)                     // one export on disk at a time
        let name = "PacketWise-\(ExportNames.safe(title, maxLength: 40))-\(stamp(.now))"
        let dir = base.appending(path: name, directoryHint: .isDirectory)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.complete])

        var files: [(path: String, data: Data)] = []
        var used = Set<String>()
        var changed = 0
        var csv = CSVRows()
        for run in runs {
            let integrity = RunIntegrity.check(run)
            if integrity == .mismatch { changed += 1 }
            var path = "runs/\(stamp(run.startedAt))-\(run.toolRaw)-\(ExportNames.safe(run.target)).json"
            var n = 2
            while used.contains(path) { path = "runs/\(stamp(run.startedAt))-\(run.toolRaw)-\(ExportNames.safe(run.target))-\(n).json"; n += 1 }
            used.insert(path)
            files.append((path, try json(run, integrity: integrity)))
            csv.add(run, integrity: integrity)
        }
        for (file, header, rows) in csv.documents where !rows.isEmpty {
            files.append(("csv/\(file).csv", Data(CSV.document(header: header, rows: rows).utf8)))
        }
        files.append(("README.txt", Data(readme(runs: runs, title: title, changed: changed).utf8)))

        var manifest: [(path: String, sha256: String)] = []
        for f in files {
            let url = dir.appending(path: f.path)
            try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                   attributes: [.protectionKey: FileProtectionType.complete])
            try f.data.write(to: url, options: [.atomic, .completeFileProtection])
            manifest.append((f.path, sha256(f.data)))
        }
        let manifestData = Data(Manifest.text(manifest).utf8)
        try manifestData.write(to: dir.appending(path: "MANIFEST.sha256"), options: [.atomic, .completeFileProtection])

        // The system zips a folder for sharing when asked to read it "for uploading".
        var coordError: NSError?
        var zipURL: URL?
        var copyError: Error?
        NSFileCoordinator().coordinate(readingItemAt: dir, options: [.forUploading], error: &coordError) { tmp in
            let dest = base.appending(path: name + ".zip")
            do { try fm.copyItem(at: tmp, to: dest); zipURL = dest } catch { copyError = error }
        }
        try? fm.removeItem(at: dir)
        guard let zip = zipURL else { throw ExportError.zip((copyError ?? coordError)?.localizedDescription ?? "unknown") }
        let zipData = try Data(contentsOf: zip)

        var listed: [ExportFile] = []
        for (f, m) in Swift.zip(files, manifest) { listed.append(ExportFile(name: m.path, sha256: m.sha256, bytes: f.data.count)) }
        listed.append(ExportFile(name: "MANIFEST.sha256", sha256: sha256(manifestData), bytes: manifestData.count))
        let record = ExportRecord(format: "zip: json, csv, MANIFEST.sha256", runIDs: runs.map(\.id), files: listed)
        context.insert(record)
        try? context.save()
        return Output(zip: zip, zipSHA256: sha256(zipData), runs: runs.count, files: files.count + 1, changed: changed)
    }

    static func sha256(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }

    static func stamp(_ d: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "yyyyMMdd-HHmmss'Z'"
        return f.string(from: d)
    }

    static func iso(_ d: Date?) -> String {
        guard let d else { return "" }
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f.string(from: d)
    }

    static func integrityText(_ i: RunIntegrity.Status) -> String {
        switch i { case .matches: "matches"; case .mismatch: "changed since saved"; case .unsealed: "not recorded" }
    }

    // MARK: One run, complete

    static func json(_ run: Run, integrity: RunIntegrity.Status) throws -> Data {
        func object(_ d: Data?) -> Any {
            guard let d, let o = try? JSONSerialization.jsonObject(with: d, options: [.fragmentsAllowed]) else { return NSNull() }
            return o
        }
        var log: Any = []
        if let blob = run.activityLog, let entries = try? ActivityLogCodec.decode(blob) {
            let e = JSONEncoder()
            e.dateEncodingStrategy = .iso8601
            log = object(try? e.encode(entries))
        }
        let c = run.context
        let doc: [String: Any] = [
            "packetwise_export": 1,
            "run": [
                "id": run.id.uuidString, "tool": run.toolRaw, "target": run.target,
                "started_utc": iso(run.startedAt), "ended_utc": iso(run.endedAt), "status": run.statusRaw,
                "error": run.errorText ?? NSNull(), "notes": run.notes, "site": run.site?.name ?? NSNull(),
                "device": run.deviceName, "app_version": run.appVersion, "payload_version": run.payloadVersion,
                "packets_sent": run.packetsSent, "bytes_sent": run.bytesSent,
                "sha256": run.sha256 ?? NSNull(), "integrity": integrityText(integrity),
            ] as [String: Any],
            "network": [
                "interface": c.interfaceName ?? NSNull(), "ipv4": c.ipv4Address ?? NSNull(),
                "prefix_length": c.ipv4PrefixLength ?? NSNull(), "ipv6": c.ipv6Addresses,
                "gateway": c.gateway ?? NSNull(), "dns_servers": c.dnsServers,
            ] as [String: Any],
            "parameters": object(run.parametersJSON),
            "output": object(run.outputJSON),
            "activity_log": log,
        ]
        return try JSONSerialization.data(withJSONObject: doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
    }

    static func readme(runs: [Run], title: String, changed: Int) -> String {
        """
        PacketWise export: \(title)
        Made \(iso(.now)) by PacketWise \(runs.last?.appVersion ?? "")
        \(runs.count) run\(runs.count == 1 ? "" : "s"), \(iso(runs.first?.startedAt)) to \(iso(runs.last?.startedAt))

        HANDLE LIKE CREDENTIALS. This is a map of a network: addresses, names, services and
        certificates. Share it only with people who should have it.

        Contents
          runs/      one JSON file per run: parameters, results, the network at the time,
                     and the activity log (everything PacketWise sent)
          csv/       one table per tool, for spreadsheets
          MANIFEST.sha256   the SHA-256 of every file above

        Verify (from inside this folder)
          Linux:  sha256sum -c MANIFEST.sha256
          macOS:  shasum -a 256 -c MANIFEST.sha256

        Each run also carries its own SHA-256, taken when it finished ("sha256" and
        "integrity" in its JSON). \(changed == 0 ? "Every run matched it at export." : "\(changed) run(s) no longer matched it at export and are marked \"changed since saved\".")

        Secret HTTP headers (Authorization, Cookie and the like) were never saved, so they
        aren't here. Request bodies are recorded only by size.

        """
    }
}

// MARK: - CSV tables

@MainActor
struct CSVRows {
    private(set) var runs: [[String]] = []
    private var tables: [String: [[String]]] = [:]

    /// The runs table, then each kind's tables in `SavedRunKind.all` order.
    var documents: [(String, [String], [[String]])] {
        [("runs", ExportColumns.runs, runs)]
            + SavedRunKind.all.flatMap(\.tables).map { ($0.name, $0.columns, tables[$0.name] ?? []) }
    }

    mutating func add(_ run: Run, integrity: RunIntegrity.Status) {
        let id = run.id.uuidString
        runs.append([id, run.toolRaw, run.target, Exporter.iso(run.startedAt), Exporter.iso(run.endedAt), run.statusRaw,
                     run.site?.name ?? "", RunSummary.line(run), "\(run.packetsSent)", "\(run.bytesSent)",
                     run.sha256 ?? "", Exporter.integrityText(integrity), run.notes])
        guard let data = run.outputJSON, let kind = SavedRunKind.of(run.tool) else { return }
        for t in kind.tables { tables[t.name, default: []] += t.rows(id, run, data) }
    }
}

// MARK: - Export sheet

struct ExportJob: Identifiable {
    let id = UUID()
    let runs: [Run]
    let title: String
}

struct ExportSheet: View {
    let job: ExportJob
    @Environment(\.modelContext) private var context
    @Environment(\.dismiss) private var dismiss
    @State private var output: Exporter.Output?
    @State private var failure: String?

    var body: some View {
        NavigationStack {
            List {
                if let o = output {
                    Section {
                        LabeledContent("Runs", value: "\(o.runs)")
                        LabeledContent("Files", value: "\(o.files) (JSON, CSV, README, manifest)")
                        if o.changed > 0 {
                            Label("\(o.changed) run\(o.changed == 1 ? "" : "s") changed since saved; exported as they are and marked.",
                                  systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange).font(.footnote)
                        }
                        ShareLink(item: o.zip) { Label("Share \(o.zip.lastPathComponent)", systemImage: "square.and.arrow.up") }
                    } footer: {
                        Text("An export is a map of a network. Handle it like credentials: share it only with people who should have it.")
                    }
                    Section {
                        Text(o.zipSHA256).font(.caption.monospaced()).textSelection(.enabled)
                    } header: {
                        Text("Zip SHA-256")
                    } footer: {
                        Text("Inside, MANIFEST.sha256 lists every file. Verify with `sha256sum -c MANIFEST.sha256` (Linux) or `shasum -a 256 -c MANIFEST.sha256` (macOS).")
                    }
                } else if let f = failure {
                    Text(f).foregroundStyle(.orange)
                } else {
                    ProgressView()
                }
            }
            .navigationTitle("Export")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
            .task {
                do { output = try Exporter.export(job.runs, title: job.title, context: context) }
                catch { failure = error.localizedDescription }
            }
        }
    }
}
