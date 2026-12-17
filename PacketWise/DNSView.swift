import SwiftUI
import PacketCore
import PacketNet
import PacketStore

/// One query's outcome, passed out of the task group by reference.
/// Large values returned through the group (the whole parsed response plus an error existential) were
/// lost or corrupted memory in optimized builds on device (2026-12-14, TestFlight build 60); a single
/// reference crosses the group intact.
final class DNSOutcome: Sendable {
    let server: String
    let label: String
    let type: DNSType
    let result: Result<DNSResult, Error>
    init(_ server: String, _ label: String, _ type: DNSType, _ result: Result<DNSResult, Error>) {
        self.server = server; self.label = label; self.type = type; self.result = result
    }
}

@Observable @MainActor
final class DNSModel {
    var name = "example.com"
    var type: DNSType? = .a                     // nil means All
    var resolvers: [Resolver]
    var custom = ""
    var forceTCP = false
    var recursionDesired = true
    private(set) var results: [String: Result<DNSResult, Error>] = [:]
    private(set) var allResults: [String: AllResult] = [:]
    private(set) var order: [String] = []
    private(set) var isRunning = false
    private(set) var queriedName = ""
    private(set) var queriedType: DNSType? = .a

    /// Looks up one name's TXT records: the hint chips under an SPF-only answer.
    func lookUpTXT(_ n: String) {
        guard !isRunning else { return }
        name = n
        type = .txt
        run()
    }

    /// The types All asks for, one query each. Never ANY: most servers refuse it (RFC 8482).
    static let allTypes: [DNSType] = [.a, .aaaa, .cname, .mx, .ns, .soa, .txt, .caa]

    /// One server's answers to an All run: every type's records, plus the _dmarc TXT.
    struct AllResult {
        var records: [DNSRecord] = []
        var empty: [DNSType] = []          // asked, answered, nothing there
        var failed: [String] = []          // type labels whose query failed outright
        var rcode = ""                     // from the A query
        var rcodeOK = true
        var queries = 0
        var slowestMs = 0.0

        func records(_ t: DNSType) -> [DNSRecord] { records.filter { $0.type == t.rawValue } }
    }

    struct Resolver: Identifiable, Hashable {
        let address: String
        let label: String
        var selected: Bool
        var id: String { address }
    }

    init(system: [String]) {
        var r = system.prefix(2).map { Resolver(address: $0, label: "System", selected: false) }
        r += [Resolver(address: "1.1.1.1", label: "Cloudflare", selected: false),
              Resolver(address: "8.8.8.8", label: "Google", selected: false),
              Resolver(address: "9.9.9.9", label: "Quad9", selected: false)]
        if !r.isEmpty { r[0].selected = true }
        if r.count > 1, r[0].label == "System" { r[r.firstIndex { $0.address == "1.1.1.1" }!].selected = true }
        resolvers = r
    }

    /// "Cloudflare" for 1.1.1.1, and so on; a typed resolver has no label.
    var labels: [String: String] { Dictionary(resolvers.map { ($0.address, $0.label) }, uniquingKeysWith: { a, _ in a }) }

    var selectedServers: [String] {
        var s = resolvers.filter(\.selected).map(\.address)
        let c = custom.trimmingCharacters(in: .whitespaces)
        if !c.isEmpty { s.append(c) }
        return s
    }

    func run() {
        let raw = name.trimmingCharacters(in: .whitespaces)
        guard !raw.isEmpty, !selectedServers.isEmpty, !isRunning else { return }
        // An address typed as the name becomes a reverse (PTR) lookup.
        let rev = DNSCodec.reverseName(for: raw)
        if rev != nil { type = .ptr }
        let qname = rev ?? raw
        queriedName = qname
        queriedType = type
        let servers = selectedServers
        order = servers
        results = [:]
        allResults = [:]
        isRunning = true
        let tcp = forceTCP, rd = recursionDesired
        let runID = UUID(), started = Date.now
        let params = Payload.DNSParams(name: qname, type: type?.label ?? "All", servers: servers, forceTCP: tcp, recursionDesired: rd)
        guard let qtype = type else {
            Task {
                await runAll(qname, servers, tcp, rd, runID)
                isRunning = false
                let out = Payload.DNSOutput(servers: servers.compactMap { s in
                    allResults[s].map { a in
                        .init(server: s, rcode: a.rcode.isEmpty ? nil : a.rcode, flags: [], rttMs: a.slowestMs,
                              records: a.records.map(Payload.Record.init),
                              error: a.failed.isEmpty ? nil : "no reply: " + a.failed.joined(separator: ", "))
                    }
                })
                await RunRecorder.save(tool: .dns, target: qname, startedAt: started, runID: runID, parameters: params, output: out)
            }
            return
        }
        Task {
            await withTaskGroup(of: DNSOutcome.self) { group in
                for s in servers {
                    group.addTask {
                        do {
                            return DNSOutcome(s, qtype.label, qtype, .success(try await DNSClient.query(
                                name: qname, type: qtype.rawValue, server: s, forceTCP: tcp, recursionDesired: rd, run: runID)))
                        } catch {
                            return DNSOutcome(s, qtype.label, qtype, .failure(error))
                        }
                    }
                }
                for await o in group { results[o.server] = o.result }
            }
            isRunning = false
            let out = Payload.DNSOutput(servers: servers.compactMap { s in
                switch results[s] {
                case .success(let d)?:
                    let flags = [d.response.authoritative ? "AA" : nil, d.response.recursionAvailable ? "RA" : nil,
                                 d.viaTCP ? "TCP" : "UDP"].compactMap { $0 }
                    return .init(server: s, rcode: d.response.rcodeLabel, flags: flags, rttMs: d.rttMs,
                                 records: (d.response.answers.isEmpty ? d.response.authority : d.response.answers).map(Payload.Record.init),
                                 error: nil)
                case .failure(let e)?:
                    return .init(server: s, rcode: nil, flags: [], rttMs: nil, records: [], error: e.localizedDescription)
                case nil: return nil
                }
            })
            await RunRecorder.save(tool: .dns, target: qname, startedAt: started, runID: runID, parameters: params, output: out)
        }
    }

    private func runAll(_ qname: String, _ servers: [String], _ tcp: Bool, _ rd: Bool, _ runID: UUID) async {
        // (server, label, type, name): the eight types at the name, plus DMARC's TXT at _dmarc.<name>.
        var jobs: [(String, String, DNSType, String)] = []
        for s in servers {
            for t in Self.allTypes { jobs.append((s, t.label, t, qname)) }
            jobs.append((s, "DMARC", .txt, "_dmarc." + qname))
        }
        for s in servers { allResults[s] = AllResult() }
        await withTaskGroup(of: DNSOutcome.self) { group in
            for (s, label, t, n) in jobs {
                group.addTask {
                    do {
                        return DNSOutcome(s, label, t, .success(try await DNSClient.query(
                            name: n, type: t.rawValue, server: s, forceTCP: tcp, recursionDesired: rd, run: runID)))
                    } catch {
                        return DNSOutcome(s, label, t, .failure(error))
                    }
                }
            }
            for await o in group {
                let s = o.server, label = o.label, t = o.type, r = o.result
                var a = allResults[s] ?? AllResult()
                a.queries += 1
                switch r {
                case .success(let d):
                    a.slowestMs = max(a.slowestMs, d.rttMs)
                    if label == "A" { a.rcode = d.response.rcodeLabel; a.rcodeOK = d.response.rcode == 0 }
                    // Only records of the asked type: an A query's CNAME chain shows up once, under CNAME.
                    let mine = d.response.answers.filter { $0.type == t.rawValue }
                    if label != "DMARC" && mine.isEmpty { a.empty.append(t) }
                    for rec in mine where !a.records.contains(rec) { a.records.append(rec) }
                case .failure:
                    a.failed.append(label)
                }
                allResults[s] = a
            }
        }
    }
}

struct DNSView: View {
    @State private var model: DNSModel
    @State private var showAdvanced = false
    @State private var askGitHubOwner = false
    @State private var githubOwner = ""

    init(systemResolvers: [String]) {
        _model = State(initialValue: DNSModel(system: systemResolvers))
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                setup
                if model.queriedType != nil, model.order.filter({ model.results[$0] != nil }).count >= 2 {
                    DNSCompareCard(order: model.order, results: model.results, labels: model.labels)
                }
                ForEach(model.order, id: \.self) { server in
                    if let r = model.results[server] { resultCard(server, r) }
                    if let a = model.allResults[server] { AllResultCard(server: server, result: a) }
                }
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("DNS")
        .siteChip()
        .navigationBarTitleDisplayMode(.inline)
        .scrollDismissesKeyboard(.interactively)
        .safeAreaInset(edge: .bottom) {
            ActionButton(title: model.isRunning ? "Looking up…" : "Look up",
                         disabled: model.isRunning || model.selectedServers.isEmpty, action: model.run)
        }
        .keyboardDone()
        .alert("GitHub Pages check", isPresented: $askGitHubOwner) {
            TextField("user or organization", text: $githubOwner)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
            Button("Look up") {
                if let n = TXTTriage.githubChallenge(owner: githubOwner, name: model.queriedName) { model.lookUpTXT(n) }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The record is named after the GitHub user or organization that owns the site.")
        }
    }

    private var setup: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                TextField("name or IP address", text: $model.name)
                    .clearButton($model.name)
                    .font(.system(.body, design: .monospaced))
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.search)
                    .onSubmit { model.run() }
                Picker("Type", selection: $model.type) {
                    Text("All").tag(DNSType?.none)
                    ForEach(DNSType.allCases, id: \.self) { Text($0.label).tag(DNSType?.some($0)) }
                }
                .pickerStyle(.menu)
                .labelsHidden()
            }
            .padding(.horizontal, 14)
            .frame(minHeight: 48)
            .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))

            Text("Ask").font(.footnote).foregroundStyle(.secondary)
            FlowChips(items: $model.resolvers)
            TextField("Other resolver IP", text: $model.custom)
                .clearButton($model.custom)
                .font(.system(.footnote, design: .monospaced))
                .keyboardType(.numbersAndPunctuation)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.go)
                .onSubmit { model.run() }

            DisclosureGroup(isExpanded: $showAdvanced) {
                VStack(alignment: .leading, spacing: 8) {
                    Toggle("Force TCP", isOn: $model.forceTCP)
                    Toggle("Recursion desired (RD)", isOn: $model.recursionDesired)
                }
                .font(.subheadline)
                .padding(.top, 8)
            } label: {
                let head = Text("Advanced").fontWeight(.semibold).foregroundStyle(.tint)
                let rest = Text((model.forceTCP ? "TCP" : "UDP, TCP if truncated") + (model.recursionDesired ? " · RD" : " · no RD"))
                    .foregroundStyle(.secondary)
                Text("\(head)  \(rest)").font(.footnote)
            }
        }
        .card()
    }

    @ViewBuilder
    private func resultCard(_ server: String, _ r: Result<DNSResult, Error>) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Text(server).font(.system(.subheadline, design: .monospaced).weight(.semibold))
                Spacer()
                switch r {
                case .success(let d):
                    Text(d.response.rcodeLabel)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(d.response.rcode == 0 ? Color.green : Color.orange)
                    Text(String(format: "%.0f ms", d.rttMs)).font(.caption.monospaced()).foregroundStyle(.secondary)
                case .failure:
                    Text("FAILED").font(.caption.weight(.bold)).foregroundStyle(.orange)
                }
            }
            switch r {
            case .success(let d):
                let flags = [d.response.authoritative ? "AA" : nil, d.response.recursionAvailable ? "RA" : nil,
                             d.viaTCP ? "TCP" : "UDP"].compactMap { $0 }.joined(separator: " · ")
                Text(flags).font(.caption).foregroundStyle(.secondary)
                if d.response.answers.isEmpty {
                    Text("No answers").font(.footnote).foregroundStyle(.secondary)
                    ForEach(Array(d.response.authority.enumerated()), id: \.offset) { recordRow($0.element, dim: true) }
                } else {
                    ForEach(Array(d.response.answers.enumerated()), id: \.offset) { recordRow($0.element, dim: false) }
                    if model.queriedType == .txt, let hints = TXTTriage.underscoreHints(name: model.queriedName, texts: txtTexts(d)) {
                        underscoreHint(hints)
                    }
                }
            case .failure(let e):
                Text(e.localizedDescription).font(.footnote).foregroundStyle(.orange)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }

    private func txtTexts(_ d: DNSResult) -> [String] {
        d.response.answers.compactMap { if case .txt(let p) = $0.data { p.joined() } else { nil } }
    }

    /// Under an SPF-only TXT answer: the underscore names where verification and policy records usually sit.
    private func underscoreHint(_ hints: [String]) -> some View {
        let q = model.queriedName
        let base = q.hasSuffix(".") ? String(q.dropLast()) : q
        return VStack(alignment: .leading, spacing: 8) {
            Text("\(Text("Only SPF here.").fontWeight(.semibold)) Verification and policy records usually sit on underscore names. Look up:")
                .font(.footnote)
            FlowLayout(spacing: 8) {
                ForEach(hints, id: \.self) { h in
                    Chip(String(h.dropLast(base.count + 1)), font: .caption.monospaced()) {
                        model.lookUpTXT(h)
                    }
                }
                Chip("_github-pages-challenge-…", font: .caption.monospaced()) { githubOwner = ""; askGitHubOwner = true }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.tint.opacity(0.15), in: RoundedRectangle(cornerRadius: 14))
        .disabled(model.isRunning)
    }

    private func recordRow(_ rec: DNSRecord, dim: Bool) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: "\(rec.typeLabel)  TTL \(rec.ttl)  \(rec.name)").font(.caption.monospaced()).foregroundStyle(.secondary)
            Text(rec.data.text).font(.system(.footnote, design: .monospaced))
                .foregroundStyle(dim ? AnyShapeStyle(.secondary) : AnyShapeStyle(.primary))
                .textSelection(.enabled)
        }
    }
}

/// Toggleable resolver chips that wrap onto as many lines as they need.
struct FlowChips: View {
    @Binding var items: [DNSModel.Resolver]

    var body: some View {
        FlowLayout(spacing: 8) {
            ForEach($items) { $item in
                Button { item.selected.toggle() } label: {
                    VStack(spacing: 0) {
                        Text(item.label).font(.caption2).foregroundStyle(item.selected ? .primary : .secondary)
                        Text(item.address).font(.footnote.monospaced())
                    }
                    .padding(.horizontal, 12).padding(.vertical, 6)
                    .frame(minHeight: 44)
                    .background(item.selected ? AnyShapeStyle(.tint.opacity(0.25)) : AnyShapeStyle(Color(.tertiarySystemGroupedBackground)),
                                in: Capsule())
                    .overlay(Capsule().stroke(item.selected ? AnyShapeStyle(.tint) : AnyShapeStyle(.clear), lineWidth: 1))
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(item.selected ? .isSelected : [])
            }
        }
    }
}

/// Lays children out left to right, wrapping to new rows.
struct FlowLayout: Layout {
    var spacing: CGFloat = 8

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? .infinity
        var x: CGFloat = 0, y: CGFloat = 0, rowHeight: CGFloat = 0, maxX: CGFloat = 0
        for s in subviews {
            let size = s.sizeThatFits(.unspecified)
            if x > 0 && x + size.width > width { x = 0; y += rowHeight + spacing; rowHeight = 0 }
            x += size.width + spacing
            maxX = max(maxX, x - spacing)
            rowHeight = max(rowHeight, size.height)
        }
        return CGSize(width: min(maxX, width), height: y + rowHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX, y = bounds.minY, rowHeight: CGFloat = 0
        for s in subviews {
            let size = s.sizeThatFits(.unspecified)
            if x > bounds.minX && x + size.width > bounds.maxX { x = bounds.minX; y += rowHeight + spacing; rowHeight = 0 }
            s.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
        }
    }
}

/// One server's All answers, grouped by type, with TXT triaged (SPF and DMARC in full, tokens folded).
struct AllResultCard: View {
    let server: String
    let result: DNSModel.AllResult

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                Text(server).font(.system(.subheadline, design: .monospaced).weight(.semibold))
                Spacer()
                if !result.rcode.isEmpty {
                    Text(result.rcode).font(.caption.weight(.bold)).foregroundStyle(result.rcodeOK ? Color.green : Color.orange)
                }
                Text("\(result.queries) queries · \(Int(result.slowestMs.rounded())) ms")
                    .font(.caption.monospaced()).foregroundStyle(.secondary)
            }
            ForEach(DNSModel.allTypes.filter { $0 != .txt }, id: \.self) { t in
                let recs = result.records(t)
                if !recs.isEmpty { section(t.label) { ForEach(Array(recs.enumerated()), id: \.offset) { row($0.element) } } }
            }
            txtSection
            if !result.empty.isEmpty {
                Text("None: " + DNSModel.allTypes.filter(result.empty.contains).map(\.label).joined(separator: ", "))
                    .font(.caption).foregroundStyle(.secondary)
            }
            if !result.failed.isEmpty {
                Text("No reply: " + result.failed.joined(separator: ", ")).font(.caption).foregroundStyle(.orange)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }

    @ViewBuilder private var txtSection: some View {
        let texts = result.records(.txt).compactMap { rec -> String? in
            if case .txt(let parts) = rec.data { return parts.joined() }   // a long SPF arrives split into strings
            return nil
        }
        let t = TXTTriage.triage(texts)
        if !t.pinned.isEmpty || !t.groups.isEmpty {
            section("TXT") {
                ForEach(Array(t.pinned.enumerated()), id: \.offset) { _, p in labeled(p.kind.rawValue, p.value) }
                ForEach(t.groups, id: \.key) { g in
                    if g.values.count == 1 {
                        labeled(g.key == "Other" ? "TXT" : g.key, g.values[0])
                    } else {
                        DisclosureGroup {
                            VStack(alignment: .leading, spacing: 6) {
                                ForEach(Array(g.values.enumerated()), id: \.offset) { value($0.element) }
                            }
                            .padding(.top, 4)
                        } label: {
                            HStack {
                                Text(g.key).font(.footnote)
                                Spacer()
                                Text("\(g.values.count)").font(.footnote.monospaced()).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
    }

    private func section<C: View>(_ title: String, @ViewBuilder _ content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            content()
        }
    }

    private func row(_ rec: DNSRecord) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: "TTL \(rec.ttl)  \(rec.name)").font(.caption.monospaced()).foregroundStyle(.secondary)
            value(rec.data.text)
        }
    }

    private func labeled(_ label: String, _ text: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            value(text)
        }
    }

    private func value(_ text: String) -> some View {
        Text(text).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
    }
}

// MARK: - Saved runs

extension SavedRunKind {
    static let dns = SavedRunKind(
        kind: .dns, tool: .dns,
        summary: { run, data in
            let d = JSONDecoder()
            guard let o = try? d.decode(Payload.DNSOutput.self, from: data) else { return nil }
            let type = (try? d.decode(Payload.DNSParams.self, from: run.parametersJSON))?.type ?? ""
            return [type, o.servers.first?.rcode].compactMap { $0 }.joined(separator: " · ")
        },
        detail: { _, data in
            guard let o = try? JSONDecoder().decode(Payload.DNSOutput.self, from: data) else { return nil }
            return AnyView(ForEach(o.servers, id: \.server) { s in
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
            })
        },
        tables: [CSVTable(name: "dns_records", columns: ExportColumns.dnsRecords) { id, run, data in
            let d = JSONDecoder()
            guard let o = try? d.decode(Payload.DNSOutput.self, from: data) else { return [] }
            let p = try? d.decode(Payload.DNSParams.self, from: run.parametersJSON)
            var rows: [[String]] = []
            for s in o.servers {
                if s.records.isEmpty {
                    rows.append([id, p?.name ?? run.target, p?.type ?? "", s.server, s.rcode ?? "", "", "", "", "", s.error ?? ""])
                }
                for r in s.records {
                    rows.append([id, p?.name ?? run.target, p?.type ?? "", s.server, s.rcode ?? "", r.name, r.type, "\(r.ttl)", r.data, s.error ?? ""])
                }
            }
            return rows
        }])
}

/// Each resolver's answer time as a bar, and whether its answer matches the others'.
struct DNSCompareCard: View {
    let order: [String]
    let results: [String: Result<DNSResult, Error>]
    let labels: [String: String]

    private struct Row: Identifiable {
        let id: String
        let ms: Double?
        let agreement: AnswerAgreement
    }

    private var rows: [Row] {
        let servers = order.filter { results[$0] != nil }
        let answers: [[String]?] = servers.map { s in
            guard case .success(let d)? = results[s] else { return nil }
            return d.response.answers.map(\.data.text)
        }
        let verdicts = AnswerAgreement.classify(answers)
        return zip(servers, verdicts).map { s, v in
            let ms: Double? = if case .success(let d)? = results[s] { d.rttMs } else { nil }
            return Row(id: s, ms: ms, agreement: v)
        }
    }

    var body: some View {
        let rows = rows
        let slowest = max(rows.compactMap(\.ms).max() ?? 1, 1)
        VStack(alignment: .leading, spacing: 10) {
            Text("Resolvers compared").font(.subheadline.weight(.semibold))
            Text("Answer time, and whether each answer matches the others.").font(.caption).foregroundStyle(.secondary)
            ForEach(rows) { r in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(labels[r.id] ?? "Other").font(.footnote)
                        Text(verbatim: r.id).font(.footnote.monospaced()).foregroundStyle(.secondary)
                        Spacer()
                        Text(r.ms.map { String(format: "%.0f ms", $0) } ?? "—").font(.footnote.monospaced())
                    }
                    HStack(spacing: 8) {
                        GeometryReader { g in
                            ZStack(alignment: .leading) {
                                Capsule().fill(Color(.tertiarySystemGroupedBackground))
                                Capsule().fill(.tint).frame(width: max(4, g.size.width * (r.ms ?? 0) / slowest))
                            }
                        }
                        .frame(height: 10)
                        .accessibilityHidden(true)
                        Text(r.agreement.rawValue.uppercased()).font(.caption2.weight(.bold))
                            .foregroundStyle(r.agreement == .agree ? Color.green : Color.orange)
                            .frame(minWidth: 56, alignment: .trailing)
                    }
                }
                .accessibilityElement(children: .combine)
            }
            if rows.contains(where: { $0.agreement == .differs }) {
                Text("\(Text("Answers differ.").fontWeight(.semibold)) Often just a different CDN edge, or a resolver that filters; compare the records and TTLs below before calling one wrong.")
                    .font(.footnote)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.orange.opacity(0.15), in: RoundedRectangle(cornerRadius: 12))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }
}
