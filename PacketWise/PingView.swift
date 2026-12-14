import SwiftUI
import Charts
import PacketCore
import PacketNet

@Observable @MainActor
final class PingModel {
    var target: String
    var options = PingOptions()
    private(set) var replies: [PingReply] = []
    private(set) var stats = PingStats()
    private(set) var isRunning = false
    private(set) var error: String?
    private var task: Task<Void, Never>?

    init(target: String) { self.target = target }

    func toggle() { isRunning ? stop() : start() }

    func start() {
        let host = target.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, !isRunning else { return }
        replies = []
        stats = PingStats()
        error = nil
        isRunning = true
        let opts = options
        task = Task {
            do {
                for try await r in ICMPPing.run(host: host, options: opts) {
                    replies.append(r)
                    stats.record(r.rttMs)
                }
            } catch {
                self.error = error.localizedDescription
            }
            isRunning = false
        }
    }

    func stop() { task?.cancel() }
}

struct PingView: View {
    @State private var model: PingModel
    @State private var showAdvanced = false

    init(defaultTarget: String) {
        _model = State(initialValue: PingModel(target: defaultTarget))
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                setupCard
                if !model.replies.isEmpty || model.error != nil { resultsCard }
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("Ping")
        .navigationBarTitleDisplayMode(.inline)
        .safeAreaInset(edge: .bottom) {
            Button(action: model.toggle) {
                Text(model.isRunning ? "Stop" : "Start")
                    .font(.headline)
                    .frame(maxWidth: .infinity, minHeight: 50)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .disabled(model.target.isEmpty)
            .padding(.horizontal, 16)
            .padding(.bottom, 8)
        }
        .onDisappear { model.stop() }
    }

    // MARK: Target, then Advanced

    private var setupCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Text("Target").font(.footnote).foregroundStyle(.secondary)
                TextField("host or address", text: $model.target)
                    .font(.system(.body, design: .monospaced))
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.go)
                    .onSubmit { model.start() }
                    .disabled(model.isRunning)
            }
            .padding(.horizontal, 14)
            .frame(minHeight: 48)
            .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))

            DisclosureGroup(isExpanded: $showAdvanced) {
                advancedControls.padding(.top, 8)
            } label: {
                let head = Text("Advanced").fontWeight(.semibold).foregroundStyle(.tint)
                let rest = Text(summary).foregroundStyle(.secondary)
                Text("\(head)  \(rest)").font(.footnote)
            }
            .disabled(model.isRunning)
        }
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
    }

    private var summary: String {
        let o = model.options
        let count = o.count.map { "\($0)×" } ?? "continuous"
        let interval = String(format: "%g s", o.interval.seconds)
        return "\(count) · every \(interval) · \(o.payloadSize) B" + (o.ttl.map { " · TTL \($0)" } ?? "") + (o.dontFragment ? " · DF" : "")
    }

    @ViewBuilder private var advancedControls: some View {
        VStack(alignment: .leading, spacing: 10) {
            Picker("Count", selection: $model.options.count) {
                Text("Continuous").tag(Int?.none)
                Text("5").tag(Int?.some(5))
                Text("10").tag(Int?.some(10))
                Text("100").tag(Int?.some(100))
            }
            Picker("Interval", selection: $model.options.interval) {
                Text("0.2 s").tag(Duration.milliseconds(200))
                Text("0.5 s").tag(Duration.milliseconds(500))
                Text("1 s").tag(Duration.seconds(1))
                Text("2 s").tag(Duration.seconds(2))
            }
            Stepper("Payload \(model.options.payloadSize) bytes", value: $model.options.payloadSize, in: 0...1472, step: 8)
            Toggle("Don't fragment (DF)", isOn: $model.options.dontFragment)
            Toggle("Set TTL", isOn: Binding(
                get: { model.options.ttl != nil },
                set: { model.options.ttl = $0 ? 64 : nil }))
            if let ttl = model.options.ttl {
                Stepper("TTL \(ttl)", value: Binding(get: { ttl }, set: { model.options.ttl = $0 }), in: 1...255)
            }
        }
        .font(.subheadline)
    }

    // MARK: Results

    private var resultsCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let error = model.error {
                Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            }
            statsGrid
            if model.replies.count > 1 { chart }
            Divider()
            ForEach(model.replies.suffix(100).reversed()) { r in replyRow(r) }
        }
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
    }

    private var statsGrid: some View {
        let s = model.stats
        return Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
            GridRow {
                stat("Sent", "\(s.sent)")
                stat("Received", "\(s.received)")
                stat("Loss", String(format: "%.0f%%", s.lossPercent), warn: s.lossPercent > 0)
            }
            GridRow {
                stat("Min", ms(s.minMs))
                stat("Avg", ms(s.avgMs))
                stat("Max", ms(s.maxMs))
            }
            GridRow {
                stat("Jitter", ms(s.jitterMs))
                stat("IP ID", IPIDPattern.classify(Array(model.replies.compactMap(\.ipID).suffix(20))).label)
                    .gridCellColumns(2)
            }
        }
    }

    private var chart: some View {
        let recent = Array(model.replies.suffix(60))
        return Chart {
            ForEach(recent) { r in
                if let rtt = r.rttMs {
                    LineMark(x: .value("Seq", r.sequence), y: .value("ms", rtt))
                        .interpolationMethod(.monotone)
                } else {
                    RuleMark(x: .value("Seq", r.sequence))
                        .foregroundStyle(.orange.opacity(0.6))
                }
            }
        }
        .chartXAxis(.hidden)
        .chartYAxisLabel("ms")
        .frame(height: 120)
        .accessibilityLabel("Round-trip time for the last \(recent.count) pings; orange lines mark lost replies")
    }

    private func replyRow(_ r: PingReply) -> some View {
        HStack {
            Text(verbatim: String(r.sequence)).foregroundStyle(.secondary).frame(minWidth: 32, alignment: .leading)
            if let rtt = r.rttMs {
                Text(r.from ?? "")
                Spacer()
                if let id = r.ipID { Text(verbatim: "id " + String(id)).foregroundStyle(.secondary) }
                if let ttl = r.ttl { Text("TTL \(ttl)").foregroundStyle(.secondary) }
                Text(String(format: "%.1f ms", rtt))
            } else {
                Text(r.problem ?? "no reply").foregroundStyle(.orange)
                if let from = r.from { Text("from \(from)").foregroundStyle(.secondary) }
                Spacer()
            }
        }
        .font(.system(.footnote, design: .monospaced))
    }

    private func stat(_ label: String, _ value: String, warn: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.system(.body, design: .monospaced).weight(.medium))
                .foregroundStyle(warn ? AnyShapeStyle(.orange) : AnyShapeStyle(.primary))
        }
    }

    private func ms(_ v: Double?) -> String { v.map { String(format: "%.1f ms", $0) } ?? "—" }
}

private extension Duration {
    var seconds: Double { Double(components.seconds) + Double(components.attoseconds) / 1e18 }
}
