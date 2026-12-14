import SwiftUI
import PacketCore
import PacketNet

@Observable @MainActor
final class PortsModel {
    var target: String
    var portsText = PortList.presets[0].ports
    var timeoutSeconds = 2
    var showClosed = true
    private(set) var rows: [Row] = []
    private(set) var isRunning = false
    private(set) var errorText: String?
    private var task: Task<Void, Never>?

    struct Row: Identifiable {
        let port: UInt16
        var result: TCPProbeResult?
        var id: UInt16 { port }
    }

    init(target: String) { self.target = target }

    var parsed: Result<[UInt16], PortList.ParseError> {
        do { return .success(try PortList.parse(portsText)) }
        catch let e as PortList.ParseError { return .failure(e) }
        catch { return .failure(.empty) }
    }

    var counts: (open: Int, closed: Int, filtered: Int, done: Int) {
        var o = 0, c = 0, f = 0
        for r in rows { switch r.result?.outcome { case .open?: o += 1; case .closed?: c += 1; case .filtered?: f += 1; case nil: break } }
        return (o, c, f, o + c + f)
    }

    func toggle() { isRunning ? stop() : start() }

    func stop() { task?.cancel(); task = nil; isRunning = false }

    func start() {
        let host = target.trimmingCharacters(in: .whitespaces)
        guard !host.isEmpty, case .success(let ports) = parsed else { return }
        errorText = nil
        rows = ports.map { Row(port: $0) }
        isRunning = true
        let timeout = Duration.seconds(timeoutSeconds)
        let run = UUID()
        task = Task {
            // One host, its ports in parallel under the Courier's limits.
            await withTaskGroup(of: (UInt16, TCPProbeResult?).self) { group in
                for port in ports {
                    group.addTask {
                        let r = try? await Courier.shared.send(ActivityEntry(proto: .tcp, destination: host, port: port), run: run) {
                            await TCPProbe.connect(host: host, port: port, timeout: timeout)
                        }
                        return (port, r)
                    }
                }
                for await (port, r) in group {
                    if let i = rows.firstIndex(where: { $0.port == port }) { rows[i].result = r }
                }
            }
            if !Task.isCancelled { isRunning = false }
        }
    }
}

struct PortsView: View {
    @State private var model: PortsModel
    @State private var showAdvanced = false

    init(defaultTarget: String) { _model = State(initialValue: PortsModel(target: defaultTarget)) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                setup
                if !model.rows.isEmpty { results }
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("Ports")
        .navigationBarTitleDisplayMode(.inline)
        .scrollDismissesKeyboard(.interactively)
        .onDisappear { model.stop() }
        .safeAreaInset(edge: .bottom) {
            Button(action: model.toggle) {
                Text(model.isRunning ? "Stop" : "Check ports")
                    .font(.headline).frame(maxWidth: .infinity, minHeight: 50)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .tint(model.isRunning ? .red : .accentColor)
            .disabled(!model.isRunning && !canStart)
            .padding(.horizontal, 16).padding(.bottom, 8)
        }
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
                .padding(.horizontal, 14)
                .frame(minHeight: 48)
                .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(PortList.presets) { p in
                        let on = model.portsText == p.ports
                        Button(p.name) { model.portsText = p.ports }
                            .font(.footnote)
                            .padding(.horizontal, 12).frame(minHeight: 36)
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
                let rest = Text("TCP connect · \(model.timeoutSeconds) s timeout").foregroundStyle(.secondary)
                Text("\(head)  \(rest)").font(.footnote)
            }
        }
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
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
            HStack(spacing: 14) {
                countLabel(c.open, "open", .green)
                countLabel(c.closed, "closed", .secondary)
                countLabel(c.filtered, "filtered", .orange)
                Spacer()
                if model.isRunning { Text("\(c.done)/\(model.rows.count)").font(.caption.monospaced()).foregroundStyle(.secondary) }
            }
            ForEach(model.rows.filter { model.showClosed || $0.result?.outcome != .closed }) { row in
                HStack {
                    Text(verbatim: String(row.port)).font(.system(.body, design: .monospaced).weight(.semibold))
                        .frame(minWidth: 60, alignment: .leading)
                    Text(PortList.service(row.port) ?? "").font(.footnote).foregroundStyle(.secondary)
                    Spacer()
                    if let r = row.result {
                        if let rtt = r.rtt {
                            Text(String(format: "%.0f ms", rtt.inMilliseconds))
                                .font(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                        Text(r.outcome.rawValue)
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(color(r.outcome))
                            .frame(minWidth: 64, alignment: .trailing)
                    } else {
                        ProgressView().controlSize(.small)
                    }
                }
                .accessibilityElement(children: .combine)
            }
        }
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
    }

    private func countLabel(_ n: Int, _ label: String, _ color: Color) -> some View {
        Text("\(Text("\(n)").font(.headline).foregroundStyle(color)) \(Text(label).font(.caption).foregroundStyle(.secondary))")
    }

    private func color(_ o: TCPProbeOutcome) -> Color {
        switch o { case .open: .green; case .closed: .secondary; case .filtered: .orange }
    }
}
