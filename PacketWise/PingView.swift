import SwiftUI
import Charts
import PacketCore
import PacketNet
import PacketStore

@Observable @MainActor
final class PingModel {
    var target: String
    var options = PingOptions()
    private(set) var replies: [PingReply] = []
    private(set) var stats = PingStats()
    private(set) var isRunning = false
    private(set) var error: String?
    private var task: Task<Void, Never>?

    /// A path-MTU search: its probes so far, then its result.
    struct MTUProbe: Identifiable { let id: Int; let payload: Int; let outcome: PathMTUSearch.Outcome }
    private(set) var mtuProbes: [MTUProbe] = []
    private(set) var mtuResult: PathMTUSearch?
    private(set) var findingMTU = false

    init(target: String) { self.target = target }

    func toggle() { isRunning ? stop() : start() }

    func start() {
        let host = target.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, !isRunning else { return }
        replies = []
        stats = PingStats()
        error = nil
        mtuProbes = []; mtuResult = nil
        isRunning = true
        let opts = options
        let runID = UUID(), started = Date.now
        task = Task {
            var failure: String?
            do {
                for try await r in ICMPPing.run(host: host, options: opts, run: runID) {
                    replies.append(r)
                    stats.record(r.rttMs)
                }
            } catch is CancellationError {
            } catch {
                self.error = error.localizedDescription
                failure = self.error
            }
            isRunning = false
            record(host, opts, runID, started, cancelled: Task.isCancelled, failure)
        }
    }

    func stop() { task?.cancel() }

    /// Pings with DF set, halving the payload, to find the largest packet that crosses the path.
    func findMTU() {
        let host = target.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, !isRunning else { return }
        replies = []; stats = PingStats(); error = nil
        mtuProbes = []; mtuResult = nil
        isRunning = true; findingMTU = true
        let runID = UUID(), started = Date.now
        task = Task {
            var failure: String?
            do {
                for try await e in PathMTUFinder.run(host: host, run: runID) {
                    switch e {
                    case .probe(let payload, let reply, let outcome):
                        replies.append(reply)
                        stats.record(reply.rttMs)
                        mtuProbes.append(MTUProbe(id: mtuProbes.count, payload: payload, outcome: outcome))
                    case .done(let s):
                        mtuResult = s
                    }
                }
            } catch is CancellationError {
            } catch {
                self.error = error.localizedDescription
                failure = self.error
            }
            isRunning = false; findingMTU = false
            var o = PingOptions(); o.dontFragment = true; o.count = replies.count
            record(host, o, runID, started, cancelled: Task.isCancelled, failure, mtu: mtuResult)
        }
    }

    /// Sets this ping to the largest payload that crossed, with DF on.
    func useLargestPayload() {
        guard let r = mtuResult else { return }
        options.payloadSize = r.fits
        options.dontFragment = true
    }

    static func verdict(_ s: PathMTUSearch) -> String {
        if s.fullSize { return "Full-size packets cross: 1500 or more." }
        if s.blackHole {
            return "Bigger packets vanish with no \"fragmentation needed\" reply: a path MTU black hole. Large transfers across this path can stall."
        }
        return "A router answered \"fragmentation needed\" for bigger packets."
    }

    private func record(_ host: String, _ o: PingOptions, _ runID: UUID, _ started: Date, cancelled: Bool, _ failure: String?,
                        mtu: PathMTUSearch? = nil) {
        let params = Payload.PingParams(payloadSize: o.payloadSize, ttl: o.ttl, dontFragment: o.dontFragment,
                                        intervalMs: Payload.ms(o.interval), timeoutMs: Payload.ms(o.timeout), count: o.count)
        let out = Payload.PingOutput(
            replies: replies.map { .init(seq: $0.sequence, rttMs: $0.rttMs, ttl: $0.ttl, ipID: $0.ipID, from: $0.from, problem: $0.problem) },
            sent: stats.sent, received: stats.received, minMs: stats.minMs, avgMs: stats.avgMs, maxMs: stats.maxMs,
            jitterMs: stats.jitterMs, lossPercent: stats.lossPercent,
            pathMTU: mtu?.mtu, mtuVerdict: mtu.map(Self.verdict))
        Task { await RunRecorder.save(tool: .ping, target: host, startedAt: started, runID: runID,
                                      cancelled: cancelled, error: failure, parameters: params, output: out) }
    }
}

struct PingView: View {
    @State private var model: PingModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var showAdvanced = false

    init(defaultTarget: String) {
        _model = State(initialValue: PingModel(target: defaultTarget))
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                setupCard
                if model.findingMTU || model.mtuResult != nil { mtuCard }
                if !model.replies.isEmpty || model.error != nil { resultsCard }
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("Ping")
        .siteChip()
        .navigationBarTitleDisplayMode(.inline)
        .safeAreaInset(edge: .bottom) {
            ActionButton(title: model.isRunning ? (model.findingMTU ? "Stop search" : "Stop") : "Start", isStop: model.isRunning,
                         disabled: model.target.isEmpty, action: model.toggle)
        }
        .scrollDismissesKeyboard(.interactively)
        .keyboardDone()
        .onDisappear { model.stop() }
        // iOS suspends the app soon after it leaves the screen and may reclaim its sockets; stop cleanly and save the run as stopped.
        .onChange(of: scenePhase) { _, phase in if phase == .background { if model.isRunning { model.stop() } } }
    }

    // MARK: Target, then Advanced

    private var setupCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Text("Target").font(.footnote).foregroundStyle(.secondary)
                TextField("host or address", text: $model.target)
                    .clearButton($model.target)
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
        .card()
    }

    private var summary: String {
        let o = model.options
        let count = o.count.map { "\($0)×" } ?? "continuous"
        let interval = String(format: "%g s", o.interval.inSeconds)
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
            Button { showAdvanced = false; model.findMTU() } label: {
                Text("Find path MTU ›").fontWeight(.semibold).frame(minHeight: 44)
            }
            .disabled(model.target.isEmpty)
            Toggle("Set TTL", isOn: Binding(
                get: { model.options.ttl != nil },
                set: { model.options.ttl = $0 ? 64 : nil }))
            if let ttl = model.options.ttl {
                Stepper("TTL \(ttl)", value: Binding(get: { ttl }, set: { model.options.ttl = $0 }), in: 1...255)
            }
        }
        .font(.subheadline)
    }

    // MARK: Path MTU

    private var mtuCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                Text("Path MTU").font(.subheadline.weight(.semibold))
                Spacer()
                if let r = model.mtuResult {
                    Text(verbatim: r.fullSize ? "≥ \(r.mtu)" : String(r.mtu))
                        .font(.system(.title, design: .monospaced).weight(.bold))
                        .foregroundStyle(r.fullSize ? Color.green : Color.orange)
                } else {
                    ProgressView()
                }
            }
            if let r = model.mtuResult {
                LabeledContent("Largest payload with DF", value: "\(r.fits) B")
                if !r.fullSize { LabeledContent("First too big", value: "\(r.fails) B (\(r.fails + PathMTUSearch.headerBytes) on the wire)") }
                LabeledContent("Probes", value: "\(r.probes + 1)")
                Text(PingModel.verdict(r)).font(.footnote)
                    .foregroundStyle(r.blackHole ? AnyShapeStyle(.orange) : AnyShapeStyle(.secondary))
                if model.options.payloadSize != r.fits || !model.options.dontFragment {
                    Button("Use \(r.fits) B for this ping") { model.useLargestPayload() }
                        .font(.subheadline.weight(.semibold)).frame(minHeight: 44)
                }
            } else {
                Text("Trying sizes with Don't Fragment set…").font(.footnote).foregroundStyle(.secondary)
            }
            ForEach(model.mtuProbes) { p in
                HStack {
                    Text(verbatim: "\(p.payload + PathMTUSearch.headerBytes) B").frame(minWidth: 70, alignment: .leading)
                    Text(p.outcome == .crossed ? "crossed" : p.outcome == .refused ? "too big (refused)" : "no answer")
                        .foregroundStyle(p.outcome == .crossed ? Color.green : Color.orange)
                    Spacer()
                }
                .font(.system(.footnote, design: .monospaced))
                .accessibilityElement(children: .combine)
            }
        }
        .font(.subheadline)
        .card()
    }

    // MARK: Results

    private var resultsCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let error = model.error {
                Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            }
            // Nothing was sent (a lookup failed): the message alone, no empty statistics.
            if !model.replies.isEmpty {
                statsGrid
                if model.replies.count > 1 { chart }
                Divider()
                ForEach(model.replies.suffix(100).reversed()) { r in replyRow(r) }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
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

// MARK: - Saved runs

extension SavedRunKind {
    static let ping = SavedRunKind(
        kind: .ping, tool: .ping,
        summary: { _, data in
            guard let o = try? JSONDecoder().decode(Payload.PingOutput.self, from: data) else { return nil }
            if let mtu = o.pathMTU { return "path MTU \(mtu)" + (o.mtuVerdict?.contains("black hole") == true ? " · black hole" : "") }
            return "\(o.sent) sent · \(Int(o.lossPercent.rounded()))% loss" + (o.avgMs.map { String(format: " · avg %.1f ms", $0) } ?? "")
        },
        detail: { _, data in
            guard let o = try? JSONDecoder().decode(Payload.PingOutput.self, from: data) else { return nil }
            return AnyView(Section("Replies") {
                LabeledContent("Min / avg / max", value: [o.minMs, o.avgMs, o.maxMs].map { $0.map { String(format: "%.1f", $0) } ?? "—" }.joined(separator: " / ") + " ms")
                if let j = o.jitterMs { LabeledContent("Jitter", value: String(format: "%.1f ms", j)) }
                ForEach(o.replies.prefix(200), id: \.seq) { r in
                    Text("seq \(r.seq)  " + (r.rttMs.map { String(format: "%.1f ms", $0) } ?? (r.problem ?? "no reply"))
                         + (r.ttl.map { "  ttl \($0)" } ?? ""))
                        .font(.caption.monospaced())
                }
            })
        },
        tables: [CSVTable(name: "ping_replies", columns: ExportColumns.pingReplies) { id, run, data in
            guard let o = try? JSONDecoder().decode(Payload.PingOutput.self, from: data) else { return [] }
            return o.replies.map { r in
                [id, run.target, "\(r.seq)", CSVNum.of(r.rttMs, "%.3f"), CSVNum.of(r.ttl), CSVNum.of(r.ipID), r.from ?? "", r.problem ?? ""]
            }
        }])
}
