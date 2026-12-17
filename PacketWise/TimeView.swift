import SwiftUI
import PacketCore
import PacketNet
import PacketStore

@Observable @MainActor
final class TimeModel {
    var servers: [DNSModel.Resolver]
    var custom = ""
    private(set) var checks: [TimeCheck] = []
    private(set) var isRunning = false

    init(gateway: String?) {
        var s: [DNSModel.Resolver] = []
        if let g = gateway { s.append(.init(address: g, label: "Gateway", selected: true)) }
        s += [.init(address: "time.apple.com", label: "Apple", selected: true),
              .init(address: "pool.ntp.org", label: "NTP Pool", selected: false)]
        servers = s
    }

    var selected: [String] {
        var s = servers.filter(\.selected).map(\.address)
        let c = custom.trimmingCharacters(in: .whitespaces)
        if !c.isEmpty, !s.contains(c) { s.append(c) }
        return s
    }

    /// One server at a time: three short UDP exchanges, each result shown as it lands.
    func run() {
        let list = selected
        guard !list.isEmpty, !isRunning else { return }
        checks = []
        isRunning = true
        let runID = UUID(), started = Date.now
        Task {
            for s in list {
                if Task.isCancelled { break }
                checks.append(await TimeClient.check(s, run: runID))
            }
            isRunning = false
            await RunRecorder.save(tool: .time, target: list.joined(separator: ", "), startedAt: started, runID: runID,
                                   parameters: Payload.TimeParams(servers: list), output: TimeReport(checks: checks))
        }
    }
}

struct TimeView: View {
    @State private var model: TimeModel

    init(gateway: String?) { _model = State(initialValue: TimeModel(gateway: gateway)) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                setup
                if !model.checks.isEmpty { TimeResultView(report: TimeReport(checks: model.checks)) }
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("Time")
        .siteChip()
        .navigationBarTitleDisplayMode(.inline)
        .scrollDismissesKeyboard(.interactively)
        .safeAreaInset(edge: .bottom) {
            ActionButton(title: model.isRunning ? "Checking…" : "Check time",
                         disabled: model.isRunning || model.selected.isEmpty, action: model.run)
        }
        .keyboardDone()
    }

    private var setup: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Ask").font(.footnote).foregroundStyle(.secondary)
            FlowChips(items: $model.servers)
            TextField("Other NTP server", text: $model.custom)
                .clearButton($model.custom)
                .font(.system(.body, design: .monospaced))
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .padding(.horizontal, 14)
                .frame(minHeight: 48)
                .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
            Text("Plain NTP on UDP 123: one question to each server you pick. PacketWise reads clocks; it never sets one.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .card()
        .disabled(model.isRunning)
    }
}

/// One card per server. Used live and in History.
struct TimeResultView: View {
    let report: TimeReport

    var body: some View {
        VStack(spacing: 12) {
            if report.checks.filter({ $0.offsetMs != nil }).count >= 2 { TimeOffsetStrip(checks: report.checks) }
            ForEach(report.checks) { c in card(c) }
        }
    }

    private func card(_ c: TimeCheck) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) {
                Text(verbatim: c.server).font(.system(.subheadline, design: .monospaced).weight(.semibold))
                Spacer()
                Text(c.verdict.rawValue.uppercased()).font(.caption.weight(.bold)).foregroundStyle(color(c.verdict))
            }
            if let a = c.address, a != c.server { Text(verbatim: a).font(.caption.monospaced()).foregroundStyle(.secondary) }
            if let k = c.kiss {
                Text("The server refused with \(k) (Kiss-o'-Death). Ask again later or pick another server.")
                    .font(.footnote).foregroundStyle(.orange)
            } else if let e = c.error {
                Text(e).font(.footnote).foregroundStyle(.orange)
            } else if let o = c.offsetMs {
                row("Its clock is", Self.offset(o), color(c.verdict))
                if let d = c.delayMs { row("Round trip", String(format: "%.0f ms", d)) }
                if let s = c.stratum { row("Stratum", "\(s)" + (c.reference.map { " · \($0)" } ?? "")) }
                if let l = c.leap { row("Leap second", ["none", "+1 s pending", "−1 s pending", "unsynchronized"][min(l, 3)]) }
                if let r = c.rootDispersionMs { row("Root dispersion", String(format: "%.1f ms", r)) }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }

    /// "12 ms ahead of this phone", "4.8 s behind this phone".
    nonisolated static func offset(_ ms: Double) -> String {
        let a = abs(ms)
        let amount = a < 1000 ? String(format: "%.0f ms", a) : a < 120_000 ? String(format: "%.1f s", a / 1000)
            : String(format: "%.0f min", a / 60_000)
        return amount + (ms >= 0 ? " ahead of this phone" : " behind this phone")
    }

    private func row(_ k: String, _ v: String, _ c: Color = .primary) -> some View {
        HStack {
            Text(k).font(.footnote).foregroundStyle(.secondary)
            Spacer()
            Text(v).font(.system(.footnote, design: .monospaced)).foregroundStyle(c).multilineTextAlignment(.trailing)
        }
        .accessibilityElement(children: .combine)
    }

    private func color(_ v: TimeCheck.Verdict) -> Color {
        switch v { case .inStep: .green; case .off: .orange; case .badlyOff: .red; case .noAnswer: .secondary }
    }
}

// MARK: - Saved runs

extension SavedRunKind {
    static let time = SavedRunKind(
        kind: .time, tool: .time,
        summary: { _, data in
            guard let r = try? JSONDecoder().decode(TimeReport.self, from: data) else { return nil }
            let worst = r.checks.compactMap(\.offsetMs).max { abs($0) < abs($1) }
            return worst.map { "worst " + TimeResultView.offset($0).replacingOccurrences(of: " this phone", with: "") }
                ?? "no answer"
        },
        detail: { _, data in
            (try? JSONDecoder().decode(TimeReport.self, from: data)).map { TimeResultView(report: $0).runDetailSection() }
        },
        tables: [CSVTable(name: "time_checks", columns: ExportColumns.timeChecks) { id, _, data in
            guard let r = try? JSONDecoder().decode(TimeReport.self, from: data) else { return [] }
            return r.checks.map { c in
                [id, c.server, c.address ?? "", CSVNum.of(c.offsetMs, "%.3f"), CSVNum.of(c.delayMs, "%.3f"), CSVNum.of(c.stratum),
                 c.reference ?? "", CSVNum.of(c.leap), CSVNum.of(c.rootDispersionMs, "%.3f"), c.verdict.rawValue,
                 c.error ?? c.kiss.map { "KoD \($0)" } ?? ""]
            }
        }])
}

/// Every answering clock as a dot on one line centred on this phone (log scale), so the odd one out shows at a glance.
struct TimeOffsetStrip: View {
    let checks: [TimeCheck]
    @ScaledMetric(relativeTo: .footnote) private var dot: CGFloat = 14

    private var answered: [TimeCheck] { checks.filter { $0.offsetMs != nil } }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Clocks against this phone").font(.subheadline.weight(.semibold))
            Text("Log scale, so a few milliseconds and several seconds both fit.").font(.caption).foregroundStyle(.secondary)
            GeometryReader { g in
                let w = g.size.width
                ZStack(alignment: .topLeading) {
                    Rectangle().fill(Color(.separator)).frame(height: 2).offset(y: dot / 2 + 8)
                    Rectangle().fill(.secondary).frame(width: 2, height: dot + 16).offset(x: w / 2 - 1)
                    ForEach(answered) { c in
                        Circle().fill(color(c.verdict)).frame(width: dot, height: dot)
                            .offset(x: w * OffsetScale.position(c.offsetMs ?? 0) - dot / 2, y: 8)
                    }
                }
            }
            .frame(height: dot + 16)
            .accessibilityHidden(true)
            HStack {
                Text("behind"); Spacer(); Text("this phone"); Spacer(); Text("ahead")
            }
            .font(.caption2).foregroundStyle(.secondary)
            .accessibilityHidden(true)
            ForEach(answered) { c in
                HStack(spacing: 8) {
                    Circle().fill(color(c.verdict)).frame(width: 10, height: 10).accessibilityHidden(true)
                    Text(verbatim: c.server).font(.footnote.monospaced())
                    Spacer()
                    Text(TimeResultView.offset(c.offsetMs ?? 0).replacingOccurrences(of: " this phone", with: ""))
                        .font(.footnote.monospaced()).foregroundStyle(color(c.verdict))
                }
                .accessibilityElement(children: .combine)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }

    private func color(_ v: TimeCheck.Verdict) -> Color {
        switch v { case .inStep: .green; case .off: .orange; case .badlyOff: .red; case .noAnswer: .secondary }
    }
}
