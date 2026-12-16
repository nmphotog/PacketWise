import SwiftUI
import SwiftData
import PacketCore
import PacketNet
import PacketStore

// MARK: - Whois (design canvas "Whois (RDAP) · domain, IP, AS")

@Observable @MainActor
final class WhoisModel {
    var text = ""
    private(set) var record: RegistrationRecord?
    private(set) var errorText: String?
    private(set) var isRunning = false
    private(set) var lookingUpPublicIP = false
    let dnsServer: String

    init(dnsServer: String?) { self.dnsServer = dnsServer ?? "1.1.1.1" }

    var detected: WhoisQuery? { WhoisQuery.parse(text) }

    func run() {
        guard !isRunning else { return }
        guard let q = detected else { errorText = WhoisError.unrecognized.errorDescription; record = nil; return }
        text = q.text
        record = nil
        errorText = nil
        isRunning = true
        let runID = UUID(), started = Date.now, server = dnsServer
        Task {
            var failure: String?
            do {
                record = try await Whois.lookup(q, dnsServer: server, run: runID)
            } catch {
                failure = error.localizedDescription
                errorText = failure
            }
            isRunning = false
            await RunRecorder.save(tool: .whois, target: q.text, startedAt: started, runID: runID, error: failure,
                                   parameters: Payload.WhoisParams(query: q.text, kind: q.kindLabel), output: record)
        }
    }

    func lookUp(_ query: String) {
        text = query
        run()
    }

    func myPublicIP() {
        guard !lookingUpPublicIP else { return }
        lookingUpPublicIP = true
        Task {
            if let ip = try? await PublicAddress.lookup() { lookUp(ip) } else { errorText = "Couldn't get this network's public address." }
            lookingUpPublicIP = false
        }
    }
}

struct WhoisView: View {
    @State private var model: WhoisModel
    @Query(filter: #Predicate<Run> { $0.toolRaw == "whois" }, sort: \Run.startedAt, order: .reverse) private var past: [Run]

    init(systemResolvers: [String]) {
        _model = State(initialValue: WhoisModel(dnsServer: systemResolvers.first))
    }

    private var recent: [String] {
        var seen: [String] = []
        for r in past where !seen.contains(r.target) { seen.append(r.target); if seen.count == 5 { break } }
        return seen
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                setup
                if let e = model.errorText {
                    Text(e).font(.footnote).foregroundStyle(.orange).frame(maxWidth: .infinity, alignment: .leading)
                        .card()
                }
                if let r = model.record {
                    WhoisResultView(record: r) { model.lookUp($0) }
                }
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("Whois")
        .siteChip()
        .navigationBarTitleDisplayMode(.inline)
        .scrollDismissesKeyboard(.interactively)
        .safeAreaInset(edge: .bottom) {
            ActionButton(title: model.isRunning ? "Looking up…" : "Look up",
                         disabled: model.isRunning || model.detected == nil, action: model.run)
        }
        .keyboardDone()
    }

    private var setup: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                TextField("domain, IP address or AS number", text: $model.text)
                    .clearButton($model.text)
                    .font(.system(.body, design: .monospaced))
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.search)
                    .onSubmit { model.run() }
                if let q = model.detected {
                    Text(q.kindLabel)
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8).padding(.vertical, 3)
                        .background(.tint.opacity(0.2), in: RoundedRectangle(cornerRadius: 8))
                        .foregroundStyle(.tint)
                }
            }
            .padding(.horizontal, 14)
            .frame(minHeight: 48)
            .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    Chip(model.lookingUpPublicIP ? "Getting public IP…" : "My public IP", minHeight: 36) { model.myPublicIP() }
                    ForEach(recent, id: \.self) { t in Chip(t, font: .footnote.monospaced(), minHeight: 36) { model.lookUp(t) } }
                }
            }
            Text("Looks up public registries (RDAP, or classic WHOIS where a domain has no RDAP). What you look up is sent to them.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .card()
    }

}

/// A registration record, laid out by kind. Used live and in History.
struct WhoisResultView: View {
    let record: RegistrationRecord
    var lookUp: ((String) -> Void)?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            switch record.kind {
            case "Domain": domain
            case "AS number": autnum
            default: network
            }
            if !record.contacts.isEmpty || record.redacted {
                card("Contacts") {
                    if record.redacted && !record.contacts.contains(where: { $0.role == "Registrant" }) {
                        row("Registrant", "Redacted for privacy", dim: true)
                    }
                    ForEach(Array(record.contacts.enumerated()), id: \.offset) { _, c in
                        row(c.role, [c.name, c.email].compactMap { $0 }.joined(separator: "\n"))
                    }
                }
            }
            sourceLine
        }
    }

    @ViewBuilder private var domain: some View {
        card("Registration") {
            if let v = record.registrar { row("Registrar", v) }
            if let d = record.created { row("Created", day(d)) }
            if let d = record.updated { row("Updated", day(d)) }
            if let d = record.expires { expiryRow(d) }
            if !record.statuses.isEmpty { row("Status", record.statuses.joined(separator: "\n")) }
            if let s = record.dnssecSigned { row("DNSSEC", s ? "signed" : "unsigned", tint: s ? .green : nil) }
        }
        if !record.nameservers.isEmpty {
            card("Name servers") { ForEach(record.nameservers, id: \.self) { row("NS", $0) } }
        }
    }

    @ViewBuilder private var network: some View {
        card("Network") {
            if let a = record.startAddress, let b = record.endAddress { row("Range", "\(a) – \(b)") }
            if !record.cidrs.isEmpty { row("CIDR", record.cidrs.joined(separator: "\n")) }
            if let v = record.name { row("Name", v) }
            if let v = record.organization { row("Organization", v) }
            if let v = record.country { row("Country", v) }
            if let v = record.registry { row("Registry", v) }
            if let d = record.created { row("Allocated", day(d)) }
        }
        if let o = record.origin {
            card("Routing") {
                row("Origin AS", "AS\(o.asn)" + (o.asName.map { " · \($0)" } ?? ""))
                row("Announced", o.prefix)
                if let lookUp {
                    Button { lookUp("AS\(o.asn)") } label: { Text(verbatim: "Look up AS\(o.asn) ›") }.font(.subheadline)
                }
            }
        }
    }

    @ViewBuilder private var autnum: some View {
        card("Autonomous system") {
            if let v = record.name { row("Name", v) }
            if let v = record.handle { row("Handle", v) }
            if let v = record.organization { row("Holder", v) }
            if let v = record.registry { row("Registry", v) }
            if let v = record.country { row("Country", v) }
            if let d = record.created { row("Allocated", day(d)) }
        }
    }

    private var sourceLine: some View {
        HStack(alignment: .firstTextBaseline) {
            Text([record.source.protocolName, record.source.server, String(format: "%.0f ms", record.source.rttMs), record.source.note]
                .compactMap { $0 }.joined(separator: " · "))
                .font(.caption).foregroundStyle(.secondary)
            Spacer()
            NavigationLink("Raw ›") { RawReplyView(text: record.raw, title: record.source.protocolName) }
                .font(.caption.weight(.semibold))
        }
        .padding(.horizontal, 4)
    }

    private func expiryRow(_ d: Date) -> some View {
        let days = Calendar.current.dateComponents([.day], from: Calendar.current.startOfDay(for: .now),
                                                   to: Calendar.current.startOfDay(for: d)).day ?? 0
        let note = days < 0 ? "expired \(-days) days ago" : (days == 0 ? "expires today" : "in \(days) days")
        let tint: Color? = days < 0 ? .red : (days < 30 ? .orange : nil)
        return row("Expires", "\(day(d)) · \(note)", tint: tint)
    }

    private func day(_ d: Date) -> String { d.formatted(.iso8601.year().month().day()) }

    private func card<C: View>(_ title: String, @ViewBuilder _ content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title.uppercased()).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }

    private func row(_ label: String, _ value: String, dim: Bool = false, tint: Color? = nil) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label).font(.footnote).foregroundStyle(.secondary).frame(width: 96, alignment: .leading)
            Text(value).font(.system(.footnote, design: dim ? .default : .monospaced))
                .foregroundStyle(tint.map { AnyShapeStyle($0) } ?? (dim ? AnyShapeStyle(.secondary) : AnyShapeStyle(.primary)))
                .textSelection(.enabled)
            Spacer(minLength: 0)
        }
    }
}

struct RawReplyView: View {
    let text: String
    let title: String

    var body: some View {
        ScrollView([.vertical, .horizontal]) {
            Text(text).font(.caption.monospaced()).textSelection(.enabled).padding(16)
        }
        .navigationTitle("Raw \(title)")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { ShareLink(item: text) }
    }
}

// MARK: - Saved runs

/// Whois output is a `RegistrationRecord`, saved with ISO 8601 dates.
func whoisRecord(_ data: Data) -> RegistrationRecord? {
    let d = JSONDecoder()
    d.dateDecodingStrategy = .iso8601
    return try? d.decode(RegistrationRecord.self, from: data)
}

extension SavedRunKind {
    static let whois = SavedRunKind(
        kind: .whois, tool: .whois,
        summary: { run, data in
            guard let r = whoisRecord(data) else { return nil }
            switch r.kind {
            case "Domain":
                guard let e = r.expires else { return r.registrar ?? r.source.protocolName }
                let days = Int(e.timeIntervalSince(run.startedAt) / 86_400)
                return days < 0 ? "expired" : "expires in \(days) days"
            case "AS number": return r.name ?? r.query
            default: return [r.origin.map { "AS\($0.asn)" }, r.registry ?? r.organization].compactMap { $0 }.joined(separator: " · ")
            }
        },
        detail: { _, data in whoisRecord(data).map { WhoisResultView(record: $0).runDetailSection() } },
        tables: [CSVTable(name: "whois", columns: ExportColumns.whois) { id, _, data in
            guard let r = whoisRecord(data) else { return [] }
            return [[id, r.query, r.kind, r.name ?? "", r.registrar ?? "", r.organization ?? "", r.registry ?? "",
                     r.country ?? "", Exporter.iso(r.created), Exporter.iso(r.expires), r.origin.map { "AS\($0.asn)" } ?? "",
                     r.source.protocolName + " " + r.source.server]]
        }])
}
