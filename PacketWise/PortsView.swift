import SwiftUI
import PacketCore
import PacketNet
import PacketStore

@Observable @MainActor
final class PortsModel {
    var target: String
    var portsText = PortList.presets[0].ports
    var timeoutSeconds = 2
    var showClosed = true
    private(set) var rows: [Row] = []
    private(set) var isRunning = false
    private(set) var errorText: String?
    /// The one address every port is checked on (a name is resolved once, before the first probe).
    private(set) var checkedAddress: String?
    private var task: Task<Void, Never>?

    struct Row: Identifiable {
        let port: UInt16
        var result: TCPProbeResult?
        /// Set when the "refusal" was really a firewall's ICMP reject (code), not an RST.
        var rejectCode: UInt8?
        var isRejected: Bool { rejectCode != nil }
        var id: UInt16 { port }
    }

    init(target: String) { self.target = target }

    var parsed: Result<[UInt16], PortList.ParseError> {
        do { return .success(try PortList.parse(portsText)) }
        catch let e as PortList.ParseError { return .failure(e) }
        catch { return .failure(.empty) }
    }

    var counts: (open: Int, closed: Int, rejected: Int, filtered: Int, done: Int) {
        var o = 0, c = 0, r = 0, f = 0
        for row in rows {
            switch row.result?.outcome {
            case .open?: o += 1
            case .closed?: if row.isRejected { r += 1 } else { c += 1 }
            case .filtered?: f += 1
            case nil: break
            }
        }
        return (o, c, r, f, o + c + r + f)
    }

    func toggle() { isRunning ? stop() : start() }

    func stop() { task?.cancel(); task = nil; isRunning = false }

    /// The run the screen shows. A stopped run may still be draining; it keeps its own rows and
    /// saves only those, and touches the screen only while it is still the current run.
    private var current = UUID()

    func start() {
        let host = target.trimmingCharacters(in: .whitespaces)
        guard !host.isEmpty, case .success(let ports) = parsed else { return }
        errorText = nil
        checkedAddress = nil
        rows = ports.map { Row(port: $0) }
        isRunning = true
        let timeout = Duration.seconds(timeoutSeconds)
        let run = UUID(), started = Date.now
        current = run
        let seconds = timeoutSeconds
        task = Task {
            var mine = ports.map { Row(port: $0) }
            // Resolve once: every port goes to the same address, the one the reject watcher listens for.
            let resolved: ResolvedHost
            do { resolved = try await HostLookup.any(host) } catch {
                if current == run && !Task.isCancelled {
                    errorText = error.localizedDescription
                    rows = []
                    isRunning = false
                }
                return
            }
            let address = resolved.address
            if current == run { checkedAddress = address }
            // Spotting a firewall reject reads ICMPv4; over IPv6 a refused port reads as closed (for now).
            let watcher = resolved.isIPv6 ? nil : await RejectWatcher.start(host: address)
            // One host, its ports in parallel under the Courier's limits.
            await withTaskGroup(of: PortOutcome.self) { group in
                for port in ports {
                    group.addTask {
                        let r = try? await Courier.shared.send(ActivityEntry(proto: .tcp, destination: address, port: port), run: run) {
                            await TCPProbe.connect(host: address, port: port, timeout: timeout)
                        }
                        return PortOutcome(port, r)
                    }
                }
                for await o in group {
                    if let i = mine.firstIndex(where: { $0.port == o.port }) { mine[i].result = o.result }
                    if current == run { rows = mine }
                }
            }
            // A firewall reject arrives as ICMP alongside the "refused"; give the last one a moment.
            try? await Task.sleep(for: .milliseconds(150))
            if let watcher {
                for (port, code) in await watcher.stop() {
                    if let i = mine.firstIndex(where: { $0.port == port }), mine[i].result?.outcome == .closed {
                        mine[i].rejectCode = code
                    }
                }
                if current == run { rows = mine }
            }
            let cancelled = Task.isCancelled
            if current == run { isRunning = false }
            let out = Payload.PortsOutput(rows: mine.map {
                .init(port: $0.port, service: PortList.service($0.port),
                      outcome: $0.isRejected ? "rejected" : ($0.result?.outcome.rawValue ?? "not checked"),
                      rttMs: $0.result?.rtt.map(Payload.ms), rejectCode: $0.rejectCode)
            })
            Task { await RunRecorder.save(tool: .ports, target: host, startedAt: started, runID: run, cancelled: cancelled,
                                          parameters: Payload.PortsParams(ports: ports, timeoutSeconds: seconds), output: out) }
        }
    }
}

/// One port's result as a single reference: task groups pass small values only (PROJECT_BRIEF working rules).
final class PortOutcome: Sendable {
    let port: UInt16
    let result: TCPProbeResult?
    init(_ port: UInt16, _ result: TCPProbeResult?) { self.port = port; self.result = result }
}

struct PortsView: View {
    @State private var model: PortsModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var showAdvanced = false

    init(defaultTarget: String) { _model = State(initialValue: PortsModel(target: defaultTarget)) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                setup
                if let e = model.errorText {
                    Text(e).font(.footnote).foregroundStyle(.orange).frame(maxWidth: .infinity, alignment: .leading)
                        .card()
                }
                if !model.rows.isEmpty { results }
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("Ports")
        .siteChip()
        .navigationBarTitleDisplayMode(.inline)
        .scrollDismissesKeyboard(.interactively)
        .onDisappear { model.stop() }
        // iOS suspends the app soon after it leaves the screen and may reclaim its sockets; stop cleanly and save the run as stopped.
        .onChange(of: scenePhase) { _, phase in if phase == .background { if model.isRunning { model.stop() } } }
        .safeAreaInset(edge: .bottom) {
            ActionButton(title: model.isRunning ? "Stop" : "Check ports", isStop: model.isRunning,
                         disabled: !model.isRunning && !canStart, action: model.toggle)
        }
        .keyboardDone()
    }

    private var canStart: Bool {
        if case .success = model.parsed { return !model.target.trimmingCharacters(in: .whitespaces).isEmpty }
        return false
    }

    private var setup: some View {
        VStack(alignment: .leading, spacing: 12) {
            TextField("host name or IP", text: $model.target)
                .clearButton($model.target)
                .font(.system(.body, design: .monospaced))
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.go)
                .onSubmit { if !model.isRunning { model.start() } }
                .padding(.horizontal, 14)
                .frame(minHeight: 48)
                .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(PortList.presets) { p in
                        let on = model.portsText == p.ports
                        Button(p.name) { model.portsText = p.ports }
                            .font(.footnote)
                            .padding(.horizontal, 12).frame(minHeight: 44)
                            .background(on ? AnyShapeStyle(.tint.opacity(0.25)) : AnyShapeStyle(Color(.tertiarySystemGroupedBackground)), in: Capsule())
                            .buttonStyle(.plain)
                            .accessibilityAddTraits(on ? .isSelected : [])
                    }
                }
            }

            TextField("22, 80, 443, 8000-8010", text: $model.portsText, axis: .vertical)
                .clearButton($model.portsText)
                .font(.system(.footnote, design: .monospaced))
                .keyboardType(.numbersAndPunctuation)
                .autocorrectionDisabled()
                .padding(10)
                .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
            portsHint

            DisclosureGroup(isExpanded: $showAdvanced) {
                VStack(alignment: .leading, spacing: 8) {
                    Picker("Timeout", selection: $model.timeoutSeconds) {
                        ForEach([1, 2, 3, 5], id: \.self) { Text("\($0) s").tag($0) }
                    }
                    Toggle("Show closed ports", isOn: $model.showClosed)
                    Text("TCP connect, one host at a time, at most \(PortList.limit) ports. iOS has no raw sockets, so this is a full handshake that's closed at once, not a SYN scan.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                .font(.subheadline)
                .padding(.top, 8)
            } label: {
                let head = Text("Advanced").fontWeight(.semibold).foregroundStyle(.tint)
                let rest = Text("TCP connect · \(model.timeoutSeconds) s timeout\(model.showClosed ? "" : " · closed hidden")").foregroundStyle(.secondary)
                Text("\(head)  \(rest)").font(.footnote)
            }
        }
        .card()
    }

    @ViewBuilder
    private var portsHint: some View {
        switch model.parsed {
        case .success(let p):
            Text("\(p.count) port\(p.count == 1 ? "" : "s")").font(.caption).foregroundStyle(.secondary)
        case .failure(let e):
            Text(message(e)).font(.caption).foregroundStyle(.orange)
        }
    }

    private func message(_ e: PortList.ParseError) -> String {
        switch e {
        case .badToken(let t): "“\(t)” isn't a port or range"
        case .outOfRange(let t): "“\(t)” is outside 1–65535"
        case .tooMany(let n): "\(n) ports; the limit is \(PortList.limit) per check"
        case .empty: "Enter at least one port"
        }
    }

    private var results: some View {
        let c = model.counts
        return VStack(alignment: .leading, spacing: 10) {
            if let a = model.checkedAddress, a != model.target.trimmingCharacters(in: .whitespaces) {
                Text(verbatim: "Checking \(a)").font(.caption.monospaced()).foregroundStyle(.secondary)
            }
            HStack(spacing: 14) {
                countLabel(c.open, "open", .green)
                countLabel(c.closed, "closed", .secondary)
                if c.rejected > 0 { countLabel(c.rejected, "rejected", .yellow) }
                countLabel(c.filtered, "filtered", .orange)
                Spacer()
                if model.isRunning { Text("\(c.done)/\(model.rows.count)").font(.caption.monospaced()).foregroundStyle(.secondary) }
            }
            ForEach(model.rows.filter { model.showClosed || $0.result?.outcome != .closed || $0.isRejected }) { row in
                HStack(alignment: .firstTextBaseline) {
                    Text(verbatim: String(row.port)).font(.system(.body, design: .monospaced).weight(.semibold))
                        .frame(minWidth: 60, alignment: .leading)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(PortList.service(row.port) ?? "").font(.footnote).foregroundStyle(.secondary)
                        if let code = row.rejectCode {
                            Text(verbatim: "firewall: \(RejectWatcher.reason(code))")
                                .font(.caption2).foregroundStyle(.yellow)
                        }
                    }
                    Spacer()
                    if let r = row.result {
                        if let rtt = r.rtt {
                            Text(String(format: "%.0f ms", rtt.inMilliseconds))
                                .font(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                        Text(row.isRejected ? "rejected" : r.outcome.rawValue)
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(row.isRejected ? Color.yellow : color(r.outcome))
                            .frame(minWidth: 64, alignment: .trailing)
                    } else {
                        ProgressView().controlSize(.small)
                    }
                }
                .accessibilityElement(children: .combine)
            }
            // Say where hidden rows would be, so an all-closed result never looks like no result.
            let hidden = model.showClosed ? 0 : model.rows.filter { $0.result?.outcome == .closed && !$0.isRejected }.count
            if hidden > 0 {
                HStack {
                    Text("\(hidden) closed port\(hidden == 1 ? "" : "s") hidden").foregroundStyle(.secondary)
                    Spacer()
                    Button("Show") { model.showClosed = true }.fontWeight(.semibold)
                }
                .font(.subheadline)
                .padding(.horizontal, 12)
                .frame(minHeight: 44)
                .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
            }
        }
        .card()
    }

    private func countLabel(_ n: Int, _ label: String, _ color: Color) -> some View {
        Text("\(Text("\(n)").font(.headline).foregroundStyle(color)) \(Text(label).font(.caption).foregroundStyle(.secondary))")
    }

    private func color(_ o: TCPProbeOutcome) -> Color {
        switch o { case .open: .green; case .closed: .secondary; case .filtered: .orange }
    }
}

// MARK: - Saved runs

extension SavedRunKind {
    static let ports = SavedRunKind(
        kind: .ports, tool: .ports,
        summary: { _, data in
            guard let o = try? JSONDecoder().decode(Payload.PortsOutput.self, from: data) else { return nil }
            let open = o.rows.filter { $0.outcome == "open" }.count
            let rejected = o.rows.filter { $0.outcome == "rejected" }.count
            return "\(o.rows.count) ports · \(open) open" + (rejected > 0 ? ", \(rejected) rejected" : "")
        },
        detail: { _, data in
            guard let o = try? JSONDecoder().decode(Payload.PortsOutput.self, from: data) else { return nil }
            return AnyView(Section("Ports") {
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
            })
        },
        tables: [CSVTable(name: "ports", columns: ExportColumns.ports) { id, run, data in
            guard let o = try? JSONDecoder().decode(Payload.PortsOutput.self, from: data) else { return [] }
            return o.rows.map { r in [id, run.target, "\(r.port)", r.service ?? "", r.outcome, CSVNum.of(r.rttMs)] }
        }])
}
