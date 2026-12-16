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
        let d = JSONDecoder()
        if let data = run.outputJSON {
            switch run.tool {
            case .discovery:
                if let o = try? d.decode(Payload.DiscoverOutput.self, from: data) {
                    Section("Hosts") {
                        ForEach(o.hosts, id: \.address) { h in
                            VStack(alignment: .leading, spacing: 1) {
                                HStack {
                                    Text(h.address).font(.subheadline.monospaced())
                                    Text(h.bonjourName ?? h.netbiosName ?? h.name ?? (h.thisDevice ? "This device" : "Unknown"))
                                        .font(.subheadline).lineLimit(1)
                                    Spacer()
                                    if let l = h.latencyMs { Text(String(format: "%.0f ms", l)).font(.caption.monospaced()).foregroundStyle(.secondary) }
                                }
                                let extra = BonjourCatalog.labels(for: h.services).prefix(3) + [h.workgroup, h.mac, h.foundBy.map { "found by \($0)" }].compactMap { $0 }
                                if !extra.isEmpty { Text(extra.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary) }
                            }
                        }
                    }
                }
            case .ping:
                if let o = try? d.decode(Payload.PingOutput.self, from: data) {
                    Section("Replies") {
                        LabeledContent("Min / avg / max", value: [o.minMs, o.avgMs, o.maxMs].map { $0.map { String(format: "%.1f", $0) } ?? "—" }.joined(separator: " / ") + " ms")
                        if let j = o.jitterMs { LabeledContent("Jitter", value: String(format: "%.1f ms", j)) }
                        ForEach(o.replies.prefix(200), id: \.seq) { r in
                            Text("seq \(r.seq)  " + (r.rttMs.map { String(format: "%.1f ms", $0) } ?? (r.problem ?? "no reply"))
                                 + (r.ttl.map { "  ttl \($0)" } ?? ""))
                                .font(.caption.monospaced())
                        }
                    }
                }
            case .trace:
                if let o = try? d.decode(Payload.TraceOutput.self, from: data) {
                    Section("Hops") {
                        ForEach(o.hops, id: \.ttl) { h in
                            let addrs = Array(NSOrderedSet(array: h.probes.compactMap(\.address))) as? [String] ?? []
                            VStack(alignment: .leading, spacing: 1) {
                                Text("\(h.ttl)  " + (addrs.isEmpty ? "* * *" : addrs.joined(separator: ", "))).font(.caption.monospaced())
                                let names = addrs.compactMap { o.names[$0] }
                                Text((names + [h.probes.map { $0.rttMs.map { String(format: "%.0f", $0) } ?? "*" }.joined(separator: " ") + " ms"]).joined(separator: " · "))
                                    .font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            case .ports:
                if let o = try? d.decode(Payload.PortsOutput.self, from: data) {
                    Section("Ports") {
                        ForEach(o.rows, id: \.port) { r in
                            HStack {
                                Text("\(r.port)").font(.subheadline.monospaced()).frame(minWidth: 56, alignment: .leading)
                                Text(r.service ?? "").font(.subheadline).foregroundStyle(.secondary)
                                Spacer()
                                Text(r.outcome).font(.caption.weight(.semibold))
                                    .foregroundStyle(r.outcome == "open" ? .green : (r.outcome == "rejected" ? .yellow : .secondary))
                                if let ms = r.rttMs { Text(String(format: "%.0f ms", ms)).font(.caption.monospaced()).foregroundStyle(.secondary) }
                            }
                        }
                    }
                }
            case .identify:
                if let r = try? d.decode(IdentifyReport.self, from: data) {
                    Section { IdentifyResultView(report: r).listRowInsets(EdgeInsets()).listRowBackground(Color.clear) }
                }
            case .tls:
                if let r = try? d.decode(TLSReport.self, from: data) {
                    Section { TLSResultView(report: r).listRowInsets(EdgeInsets()).listRowBackground(Color.clear) }
                }
            case .http:
                if let r = try? d.decode(HTTPReport.self, from: data) {
                    Section { HTTPResultView(report: r).listRowInsets(EdgeInsets()).listRowBackground(Color.clear) }
                }
            case .whois:
                if let r = whoisRecord(data) {
                    Section { WhoisResultView(record: r).listRowInsets(EdgeInsets()).listRowBackground(Color.clear) }
                }
            case .time:
                if let r = try? d.decode(TimeReport.self, from: data) {
                    Section { TimeResultView(report: r).listRowInsets(EdgeInsets()).listRowBackground(Color.clear) }
                }
            case .dns:
                if let o = try? d.decode(Payload.DNSOutput.self, from: data) {
                    ForEach(o.servers, id: \.server) { s in
                        Section {
                            if let e = s.error { Text(e).font(.caption).foregroundStyle(.orange) }
                            ForEach(Array(s.records.enumerated()), id: \.offset) { _, r in
                                VStack(alignment: .leading, spacing: 1) {
                                    Text("\(r.type)  TTL \(r.ttl)  \(r.name)").font(.caption2.monospaced()).foregroundStyle(.secondary)
                                    Text(r.data).font(.caption.monospaced()).textSelection(.enabled)
                                }
                            }
                        } header: {
                            Text(([s.server, s.rcode] + s.flags.map { Optional($0) }).compactMap { $0 }.joined(separator: " · "))
                        }
                    }
                }
            default:
                EmptyView()
            }
        }
    }
}
