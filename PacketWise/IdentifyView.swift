import SwiftUI
import PacketCore
import PacketNet
import PacketStore

// MARK: - Identify (design canvas "Identify · best guess with its evidence")

@Observable @MainActor
final class IdentifyModel {
    var target: String
    var portsText = IdentifyPorts.standard.map(String.init).joined(separator: ", ")
    let bonjourName: String?
    let bonjourTypes: [String]
    private(set) var report: IdentifyReport?
    private(set) var errorText: String?
    private(set) var isRunning = false

    init(target: String, bonjourName: String? = nil, bonjourTypes: [String] = []) {
        self.target = target; self.bonjourName = bonjourName; self.bonjourTypes = bonjourTypes
    }

    var ports: [UInt16]? { try? PortList.parse(portsText) }

    func run() {
        let t = target.trimmingCharacters(in: .whitespaces)
        guard !t.isEmpty, !isRunning, let ports else { return }
        report = nil; errorText = nil; isRunning = true
        let runID = UUID(), started = Date.now, name = bonjourName, types = bonjourTypes
        Task {
            let address: String
            do { address = try await HostLookup.ipv4(t) } catch {
                errorText = error.localizedDescription
                isRunning = false
                return
            }
            let r = await Identify.run(address: address, target: t, ports: ports, knownBonjourName: name, knownBonjourTypes: types, run: runID)
            report = r
            isRunning = false
            await RunRecorder.save(tool: .identify, target: t, startedAt: started, runID: runID,
                                   parameters: Payload.IdentifyParams(target: t, ports: ports), output: r)
        }
    }
}

struct IdentifyView: View {
    @State private var model: IdentifyModel
    @State private var showAdvanced = false

    init(target: String, bonjourName: String? = nil, bonjourTypes: [String] = []) {
        _model = State(initialValue: IdentifyModel(target: target, bonjourName: bonjourName, bonjourTypes: bonjourTypes))
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                setup
                if let e = model.errorText {
                    Text(e).font(.footnote).foregroundStyle(.orange).frame(maxWidth: .infinity, alignment: .leading)
                        .card()
                }
                if model.isRunning {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text("Pinging, reading banners and asking for names: about 5 seconds.").font(.footnote).foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 4)
                }
                if let r = model.report { IdentifyResultView(report: r) }
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("Identify")
        .siteChip()
        .navigationBarTitleDisplayMode(.inline)
        .scrollDismissesKeyboard(.interactively)
        .safeAreaInset(edge: .bottom) {
            ActionButton(title: model.isRunning ? "Identifying…" : "Identify",
                         disabled: model.isRunning || model.target.trimmingCharacters(in: .whitespaces).isEmpty || model.ports == nil,
                         action: model.run)
        }
        .keyboardDone()
    }

    private var setup: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Text("Target").font(.footnote).foregroundStyle(.secondary)
                TextField("host or IP", text: $model.target)
                    .clearButton($model.target)
                    .font(.system(.body, design: .monospaced))
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.go)
                    .onSubmit { model.run() }
            }
            .padding(.horizontal, 14)
            .frame(minHeight: 48)
            .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))

            DisclosureGroup(isExpanded: $showAdvanced) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Ports to read").font(.footnote).foregroundStyle(.secondary)
                    TextField("ports", text: $model.portsText, axis: .vertical)
                        .clearButton($model.portsText)
                        .font(.system(.footnote, design: .monospaced))
                        .keyboardType(.numbersAndPunctuation)
                        .padding(10)
                        .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 10))
                    Button("Reset to the standard ports") {
                        model.portsText = IdentifyPorts.standard.map(String.init).joined(separator: ", ")
                    }
                    .font(.footnote)
                }
                .padding(.top, 8)
            } label: {
                let head = Text("Advanced").fontWeight(.semibold).foregroundStyle(.tint)
                let rest = Text("6 pings · banners on \(model.ports?.count ?? 0) ports · 2 s").foregroundStyle(.secondary)
                Text("\(head)  \(rest)").font(.footnote)
            }
            Text("Banners are read, never answered: PacketWise connects, waits up to 2 s for the greeting, and hangs up. Web ports get one HEAD / that names PacketWise.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .card()
    }
}

/// The verdict, its evidence, banners and names. Used live and in History.
struct IdentifyResultView: View {
    let report: IdentifyReport

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            verdict
            if !report.evidence.isEmpty {
                card("How we know") {
                    ForEach(Array(report.evidence.enumerated()), id: \.offset) { _, e in evidenceRow(e) }
                }
            }
            banners
            names
        }
    }

    private var verdict: some View {
        let v = report.verdict
        let color: Color = switch v.confidence { case .high: .green; case .medium: .yellow; case .low: .orange; case .none: .secondary }
        var notes: [String] = []
        if v.agreeing > 0 { notes.append("\(v.agreeing) sign\(v.agreeing == 1 ? "" : "s") agree") }
        if v.disagreeing > 0 { notes.append("\(v.disagreeing) disagree\(v.disagreeing == 1 ? "s" : "")") }
        if let g = report.ttlGuess { notes.append(g.hops == 0 ? "on this network" : "\(g.hops) hop\(g.hops == 1 ? "" : "s") away") }
        notes.append("\(report.pingsAnswered) of 6 pings answered")
        return VStack(alignment: .leading, spacing: 6) {
            Text("Best guess").font(.caption).foregroundStyle(.secondary)
            Text(v.label).font(.title3.weight(.semibold))
            HStack(spacing: 8) {
                Text(v.confidence == .none ? v.confidence.rawValue : "\(v.confidence.rawValue) confidence")
                    .font(.caption.weight(.bold)).foregroundStyle(color)
                    .padding(.horizontal, 8).padding(.vertical, 3)
                    .background(color.opacity(0.15), in: RoundedRectangle(cornerRadius: 8))
            }
            Text(notes.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
            Text(report.address).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }

    /// A web address for ports that speak HTTP: plain on 80, 8000 and 8080; TLS on 443 and 8443.
    static func webURL(_ address: String, _ port: UInt16) -> String? {
        switch port {
        case 80: "http://\(address)/"
        case 443: "https://\(address)/"
        case 8000, 8080: "http://\(address):\(port)/"
        case 8443: "https://\(address):\(port)/"
        default: nil
        }
    }

    private func evidenceRow(_ e: Evidence) -> some View {
        let color: Color = switch e.weight { case .strong: .green; case .medium: .yellow; case .weak: .secondary }
        return VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(e.source).font(.caption).foregroundStyle(.secondary)
                Spacer()
                Text(e.weight.label).font(.caption2.weight(.semibold)).foregroundStyle(color)
            }
            Text(verbatim: e.fact).font(.footnote.monospaced()).textSelection(.enabled)
            Text(e.meaning).font(.caption).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder private var banners: some View {
        let open = report.ports.filter { $0.state == "open" }
        let closed = report.ports.filter { $0.state == "closed" }.map { String($0.port) }
        let silent = report.ports.filter { $0.state == "filtered" }.map { String($0.port) }
        card("Ports and banners") {
            if open.isEmpty { Text("No port answered.").font(.footnote).foregroundStyle(.secondary) }
            ForEach(open, id: \.port) { p in
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(verbatim: String(p.port)).font(.subheadline.monospaced().weight(.semibold))
                        Text(p.service ?? "").font(.subheadline).foregroundStyle(.secondary)
                        Text("open").font(.caption.weight(.semibold)).foregroundStyle(.green)
                    }
                    if let b = p.banner {
                        Text(verbatim: b).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(6).textSelection(.enabled)
                    }
                    if p.port == 22, let url = URL(string: "ssh://\(report.address)") {
                        Link("Open in SSH app ›", destination: url).font(.footnote)
                    }
                    if let url = Self.webURL(report.address, p.port) {
                        NavigationLink { HTTPView(url: url) } label: { Text("Open in HTTP ›") }.font(.footnote)
                    }
                    if [443, 8443].contains(p.port) {
                        NavigationLink { TLSView(target: "\(report.address):\(p.port)") } label: { Text("Inspect TLS ›") }.font(.footnote)
                    }
                }
            }
            if !closed.isEmpty { Text("Closed: " + closed.joined(separator: ", ")).font(.caption).foregroundStyle(.secondary) }
            if !silent.isEmpty { Text("No answer: " + silent.joined(separator: ", ")).font(.caption).foregroundStyle(.secondary) }
        }
    }

    @ViewBuilder private var names: some View {
        card("Names") {
            nameRow("Reverse DNS", report.reverseDNS)
            nameRow("Bonjour", report.bonjourName.map { n in
                ([n] + BonjourCatalog.labels(for: report.bonjourTypes).prefix(3)).joined(separator: " · ")
            })
            nameRow("NetBIOS", report.netbios.map { n in [n, report.workgroup].compactMap { $0 }.joined(separator: " · ") })
            if let ip = report.ipid { nameRow("IP ID", ip) }
        }
    }

    private func nameRow(_ label: String, _ value: String?) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label).font(.footnote).foregroundStyle(.secondary).frame(width: 96, alignment: .leading)
            Text(verbatim: value ?? "no answer").font(.footnote).foregroundStyle(value == nil ? .secondary : .primary).textSelection(.enabled)
            Spacer(minLength: 0)
        }
    }

    private func card<C: View>(_ title: String, @ViewBuilder _ content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title.uppercased()).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }
}

// MARK: - Saved runs

extension SavedRunKind {
    static let identify = SavedRunKind(
        kind: .identify, tool: .identify,
        summary: { _, data in
            guard let r = try? JSONDecoder().decode(IdentifyReport.self, from: data) else { return nil }
            return r.verdict.confidence == .none ? "no clear answer" : "\(r.verdict.label) · \(r.verdict.confidence.rawValue.lowercased())"
        },
        detail: { _, data in
            (try? JSONDecoder().decode(IdentifyReport.self, from: data)).map { IdentifyResultView(report: $0).runDetailSection() }
        },
        tables: [CSVTable(name: "identify", columns: ExportColumns.identify) { id, _, data in
            guard let r = try? JSONDecoder().decode(IdentifyReport.self, from: data) else { return [] }
            return [[id, r.target, r.address, r.verdict.label, r.verdict.confidence.rawValue, "\(r.verdict.agreeing)",
                     "\(r.verdict.disagreeing)", CSVNum.of(r.ttl), r.ports.filter { $0.state == "open" }.map { "\($0.port)" }.joined(separator: " "),
                     r.reverseDNS ?? "", r.netbios ?? ""]]
        }])
}
