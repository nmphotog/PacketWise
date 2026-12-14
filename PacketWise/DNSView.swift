import SwiftUI
import PacketCore
import PacketNet

@Observable @MainActor
final class DNSModel {
    var name = "example.com"
    var type: DNSType = .a
    var resolvers: [Resolver]
    var custom = ""
    var forceTCP = false
    var recursionDesired = true
    private(set) var results: [String: Result<DNSResult, Error>] = [:]
    private(set) var order: [String] = []
    private(set) var isRunning = false
    private(set) var queriedName = ""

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
        let qtype = type
        queriedName = qname
        let servers = selectedServers
        order = servers
        results = [:]
        isRunning = true
        let tcp = forceTCP, rd = recursionDesired
        Task {
            await withTaskGroup(of: (String, Result<DNSResult, Error>).self) { group in
                for s in servers {
                    group.addTask {
                        do {
                            return (s, .success(try await DNSClient.query(name: qname, type: qtype.rawValue, server: s,
                                                                          forceTCP: tcp, recursionDesired: rd)))
                        } catch {
                            return (s, .failure(error))
                        }
                    }
                }
                for await (s, r) in group { results[s] = r }
            }
            isRunning = false
        }
    }
}

struct DNSView: View {
    @State private var model: DNSModel
    @State private var showAdvanced = false

    init(systemResolvers: [String]) {
        _model = State(initialValue: DNSModel(system: systemResolvers))
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                setup
                ForEach(model.order, id: \.self) { server in
                    if let r = model.results[server] { resultCard(server, r) }
                }
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("DNS")
        .navigationBarTitleDisplayMode(.inline)
        .scrollDismissesKeyboard(.interactively)
        .safeAreaInset(edge: .bottom) {
            Button(action: model.run) {
                Text(model.isRunning ? "Looking up…" : "Look up")
                    .font(.headline).frame(maxWidth: .infinity, minHeight: 50)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .disabled(model.isRunning || model.selectedServers.isEmpty)
            .padding(.horizontal, 16).padding(.bottom, 8)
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
                    ForEach(DNSType.allCases, id: \.self) { Text($0.label).tag($0) }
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
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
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
                }
            case .failure(let e):
                Text(e.localizedDescription).font(.footnote).foregroundStyle(.orange)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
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
