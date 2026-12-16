import SwiftUI
import SwiftData
import PacketCore
import PacketNet
import PacketStore

// MARK: - Run detail

struct RunDetailView: View {
    @Bindable var run: Run
    @Query(sort: \Site.name) private var sites: [Site]
    @State private var copied = false
    @State private var exportJob: ExportJob?

    var body: some View {
        let integrity = RunIntegrity.check(run)
        List {
            Section {
                VStack(alignment: .leading, spacing: 4) {
                    Text(run.target).font(.title3.monospaced()).textSelection(.enabled)
                    Text(headline).font(.caption).foregroundStyle(.secondary)
                    Text(RunSummary.line(run)).font(.subheadline)
                }
            }
            RunResultsSection(run: run)
            Section("Filed under") {
                Picker("Site", selection: $run.site) {
                    Text("Unfiled").tag(Site?.none)
                    ForEach(sites) { Text($0.name).tag(Site?.some($0)) }
                }
            }
            Section("Network at the time") {
                if let ip = run.context.ipv4Address {
                    contextRow("Interface", "\(run.context.interfaceName ?? "?") · \(ip)/\(run.context.ipv4PrefixLength ?? 0)")
                }
                contextRow("Gateway", run.context.gateway ?? "—")
                contextRow("DNS", run.context.dnsServers.isEmpty ? "—" : run.context.dnsServers.joined(separator: ", "))
            }
            Section("Notes") {
                TextField("What you saw, what the customer said…", text: $run.notes, axis: .vertical).lineLimit(1...6)
            }
            Section("Activity log") {
                NavigationLink {
                    ActivityLogView(run: run)
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(run.packetsSent.formatted()) packets · \(run.bytesSent.formatted(.byteCount(style: .file))) sent")
                        Text(protocolBreakdown).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            Section {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("SHA-256")
                        switch integrity {
                        case .matches: Label("matches", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
                        case .mismatch: Label("changed since saved", systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        case .unsealed: Text("not recorded").foregroundStyle(.secondary)
                        }
                        Spacer()
                        if let h = run.sha256 {
                            Button(copied ? "Copied" : "Copy") { UIPasteboard.general.string = h; copied = true }
                                .buttonStyle(.borderless)
                        }
                    }
                    .font(.subheadline)
                    if let h = run.sha256 {
                        Text(h).font(.caption2.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }
            } header: {
                Text("Integrity")
            } footer: {
                Text("Taken when the run finished; covers its parameters, results and activity log. Notes and filing aren't covered, so you can change them. A mismatch is shown, never repaired.")
            }
            Section {
                LabeledContent("Device", value: run.deviceName)
                LabeledContent("PacketWise", value: run.appVersion)
            }
            .font(.caption)
        }
        .navigationTitle(run.tool.title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("Export", systemImage: "square.and.arrow.up") {
                    exportJob = ExportJob(runs: [run], title: "\(run.tool.title) \(run.target)")
                }
            }
        }
        .sheet(item: $exportJob) { ExportSheet(job: $0) }
    }

    private func contextRow(_ label: String, _ value: String) -> some View {
        LabeledContent { Text(value).font(.subheadline.monospaced()) } label: { Text(label).font(.subheadline) }
    }

    private var headline: String {
        var s = run.startedAt.formatted(date: .abbreviated, time: .standard)
        if let end = run.endedAt { s += String(format: " · %.1f s", end.timeIntervalSince(run.startedAt)) }
        s += " · " + run.status.rawValue
        return s
    }

    private var protocolBreakdown: String {
        guard let data = run.activityLog, let entries = try? ActivityLogCodec.decode(data) else { return "" }
        let counts = Dictionary(grouping: entries, by: \.proto).mapValues(\.count)
        return counts.sorted { $0.value > $1.value }.map { "\($0.key.rawValue.uppercased()) \($0.value)" }.joined(separator: " · ")
    }
}

struct ActivityLogView: View {
    let run: Run

    var body: some View {
        let entries = (run.activityLog.flatMap { try? ActivityLogCodec.decode($0) }) ?? []
        List {
            Section {
                ForEach(Array(entries.prefix(1000).enumerated()), id: \.offset) { _, e in
                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(e.proto.rawValue.uppercased()) \(e.destination)\(e.port.map { ":\($0)" } ?? "") · \(e.bytes) B")
                            .font(.caption.monospaced())
                        Text([e.time.formatted(.dateTime.hour().minute().second()), e.note].compactMap { $0 }.joined(separator: " · "))
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                }
            } footer: {
                Text(entries.count > 1000 ? "First 1,000 of \(entries.count) entries." : "Everything PacketWise sent for this run.")
            }
        }
        .navigationTitle("Activity log")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// The saved results, per tool.
struct RunResultsSection: View {
    let run: Run

    var body: some View {
        if let data = run.outputJSON, let section = SavedRunKind.of(run.tool)?.detail(run, data) {
            section
        }
    }
}
