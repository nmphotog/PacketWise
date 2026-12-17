import SwiftUI
import PacketCore
import PacketNet
import PacketStore

@Observable @MainActor
final class TraceModel {
    var target: String
    var options = TraceOptions()
    var tcpPortText = "443"
    private(set) var hops: [TraceHop] = []
    private(set) var resolved: String?
    private(set) var names: [String: String] = [:]
    /// Address → "AS13335 · CLOUDFLARENET", when "Origin AS per hop" is on (asks Team Cymru; public hops only).
    private(set) var origins: [String: String] = [:]
    var originEnabled = false { didSet { if originEnabled { for h in hops { for a in h.addresses { lookUpOrigin(a) } } } } }
    var dnsServer = "1.1.1.1"
    private var originRun = UUID()
    private(set) var isRunning = false
    private(set) var errorText: String?
    private(set) var tracedLabel = ""
    private var task: Task<Void, Never>?

    init(target: String) { self.target = target }

    func toggle() { isRunning ? stop() : start() }
    func stop() { task?.cancel(); task = nil; isRunning = false }

    func start() {
        let host = target.trimmingCharacters(in: .whitespaces)
        guard !host.isEmpty else { return }
        if let p = UInt16(tcpPortText), p > 0 { options.tcpPort = p }
        hops = []; resolved = nil; errorText = nil; origins = [:]; originRun = runIDForOrigins()
        isRunning = true
        let opts = options
        let runID = UUID(), started = Date.now
        tracedLabel = opts.mode == .tcp ? "TCP \(opts.tcpPort)" : (opts.mode == .udp ? "UDP \(opts.udpBasePort)+" : "ICMP")
        current = runID
        task = Task {
            var failure: String?
            // This run's own results: a stopped run may still be draining while a new one starts.
            var myHops: [TraceHop] = []
            var myResolved: String?
            do {
                for try await event in Traceroute.run(host: host, options: opts, run: runID) {
                    switch event {
                    case .resolved(let r):
                        myResolved = r
                        if current == runID { resolved = r }
                    case .hop(let h):
                        myHops.append(h)
                        guard current == runID else { continue }
                        hops = myHops
                        for a in h.addresses where names[a] == nil { lookUp(a) }
                        if originEnabled { for a in h.addresses { lookUpOrigin(a) } }
                    }
                }
            } catch is CancellationError {
            } catch {
                if current == runID { errorText = error.localizedDescription }
                failure = error.localizedDescription
            }
            let cancelled = Task.isCancelled
            if current == runID && !cancelled { isRunning = false }
            record(host, opts, runID, started, cancelled: cancelled, failure, hops: myHops, resolved: myResolved)
        }
    }

    /// The run the screen shows.
    private var current = UUID()

    private func record(_ host: String, _ o: TraceOptions, _ runID: UUID, _ started: Date, cancelled: Bool, _ failure: String?,
                        hops: [TraceHop], resolved: String?) {
        let params = Payload.TraceParams(mode: o.mode.rawValue, tcpPort: o.tcpPort, udpBasePort: o.udpBasePort,
                                         firstHop: o.firstHop, maxHops: o.maxHops, probesPerHop: o.probesPerHop,
                                         timeoutMs: Payload.ms(o.timeout))
        let mine = Set(hops.flatMap(\.addresses))
        let names = self.names.filter { !$0.value.isEmpty && mine.contains($0.key) }
        let origins = self.origins.filter { !$0.value.isEmpty && mine.contains($0.key) }
        let out = Payload.TraceOutput(resolved: resolved,
                                      hops: hops.map { .init(ttl: $0.ttl, probes: $0.probes.map(Payload.TraceProbeOut.init)) },
                                      names: names, origins: origins.isEmpty ? nil : origins)
        Task { await RunRecorder.save(tool: .trace, target: host, startedAt: started, runID: runID,
                                      cancelled: cancelled, error: failure, parameters: params, output: out) }
    }

    private func runIDForOrigins() -> UUID { UUID() }

    private func lookUpOrigin(_ address: String) {
        guard origins[address] == nil else { return }
        origins[address] = ""   // asked
        let server = dnsServer, run = originRun
        Task {
            if let o = await OriginAS.shared.origin(for: address, dnsServer: server, run: run) {
                origins[address] = "AS\(o.asn)" + (o.asName.map { " · \($0)" } ?? "")
            }
        }
    }

    private func lookUp(_ address: String) {
        names[address] = ""   // asked; empty until an answer comes
        guard let v = IPv4Address.parse(address) else { return }
        Task {
            if let n = await ReverseDNS.name(for: v) { names[address] = n }
        }
    }
}

struct TraceView: View {
    @State private var model: TraceModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var showAdvanced = false
    @AppStorage("traceOriginAS") private var originAS = false
    private let dnsServer: String?

    init(defaultTarget: String = "1.1.1.1", dnsServer: String? = nil) {
        _model = State(initialValue: TraceModel(target: defaultTarget))
        self.dnsServer = dnsServer
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                setup
                if model.hops.filter({ !$0.probes.compactMap(\.rttMs).isEmpty }).count >= 2 {
                    TraceLatencyCard(hops: model.hops, origins: model.origins)
                }
                if !model.hops.isEmpty || model.isRunning || model.errorText != nil { results }
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("Trace")
        .siteChip()
        .navigationBarTitleDisplayMode(.inline)
        .scrollDismissesKeyboard(.interactively)
        .onDisappear { model.stop() }
        // iOS suspends the app soon after it leaves the screen and may reclaim its sockets; stop cleanly and save the run as stopped.
        .onChange(of: scenePhase) { _, phase in if phase == .background { if model.isRunning { model.stop() } } }
        .onAppear {
            if let dnsServer { model.dnsServer = dnsServer }
            model.originEnabled = originAS
        }
        .onChange(of: originAS) { _, on in model.originEnabled = on }
        .safeAreaInset(edge: .bottom) {
            ActionButton(title: model.isRunning ? "Stop" : (model.hops.isEmpty ? "Trace" : "Trace again"),
                         isStop: model.isRunning,
                         disabled: model.target.trimmingCharacters(in: .whitespaces).isEmpty, action: model.toggle)
        }
        .keyboardDone()
    }

    // MARK: Setup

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
                    .onSubmit { if !model.isRunning { model.start() } }
            }
            .padding(.horizontal, 14)
            .frame(minHeight: 48)
            .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))

            HStack(spacing: 10) {
                Picker("Probe", selection: $model.options.mode) {
                    ForEach(TraceMode.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                if model.options.mode == .tcp {
                    HStack(spacing: 6) {
                        Text("Port").font(.footnote).foregroundStyle(.secondary)
                        TextField("443", text: $model.tcpPortText)
                            .clearButton($model.tcpPortText)
                            .font(.system(.body, design: .monospaced))
                            .keyboardType(.numberPad)
                            .frame(width: 88)
                    }
                    .padding(.horizontal, 10)
                    .frame(minHeight: 44)
                    .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 10))
                }
            }

            DisclosureGroup(isExpanded: $showAdvanced) {
                VStack(alignment: .leading, spacing: 8) {
                    Stepper("Max hops \(model.options.maxHops)", value: $model.options.maxHops, in: 1...64)
                    Stepper("First hop \(model.options.firstHop)", value: $model.options.firstHop, in: 1...max(1, model.options.maxHops))
                    Stepper("Probes per hop \(model.options.probesPerHop)", value: $model.options.probesPerHop, in: 1...5)
                    Picker("Timeout", selection: $model.options.timeout) {
                        Text("1 s").tag(Duration.seconds(1))
                        Text("2 s").tag(Duration.seconds(2))
                        Text("3 s").tag(Duration.seconds(3))
                    }
                    if model.options.mode == .udp {
                        Stepper("UDP base port \(String(model.options.udpBasePort))", value: $model.options.udpBasePort, in: 1024...65000, step: 100)
                    }
                    Text(modeNote).font(.caption).foregroundStyle(.secondary)
                    Toggle("Origin AS per hop", isOn: $originAS)
                    Text("Asks Team Cymru about each public hop address, over DNS. Private and local addresses are never sent.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                .font(.subheadline)
                .padding(.top, 8)
            } label: {
                let head = Text("Advanced").fontWeight(.semibold).foregroundStyle(.tint)
                let o = model.options
                let rest = Text("max \(o.maxHops) hops · \(o.probesPerHop) probes · \(Int(o.timeout.inSeconds)) s" + (originAS ? " · AS" : "")).foregroundStyle(.secondary)
                Text("\(head)  \(rest)").font(.footnote)
            }
        }
        .card()
    }

    private var modeNote: String {
        switch model.options.mode {
        case .icmp: "ICMP echo with rising TTL, like Windows tracert."
        case .udp: "UDP to high ports with rising TTL, like Unix and Cisco traceroute. The target answers with port unreachable."
        case .tcp: "A TCP connection attempt to the port with rising TTL. Gets through firewalls that allow that port; the target answers SYN-ACK (open) or RST (closed). iOS has no raw sockets, so this is a full connect that's reset at once."
        }
    }

    // MARK: Results

    private var results: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: model.resolved.map { r in r == model.target ? r : "\(model.target) (\(r))" } ?? model.target)
                        .font(.system(.subheadline, design: .monospaced).weight(.semibold))
                    Text(verbatim: model.tracedLabel).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if model.isRunning { ProgressView().controlSize(.small) }
            }
            .padding(.bottom, 10)
            if let e = model.errorText {
                Text(e).font(.footnote).foregroundStyle(.orange).padding(.bottom, 8)
            }
            ForEach(model.hops) { hop in
                hopRow(hop)
                Divider()
            }
            if let last = model.hops.last, !last.reachedDestination, !last.hitUnreachable, !model.isRunning, model.errorText == nil {
                Text("Stopped at \(model.options.maxHops) hops without reaching the target.")
                    .font(.footnote).foregroundStyle(.secondary).padding(.top, 8)
            }
        }
        .card()
    }

    private func hopRow(_ hop: TraceHop) -> some View {
        let isDest = hop.reachedDestination
        let tint: Color = isDest ? .accentColor : (hop.hitUnreachable ? .orange : .primary)
        return HStack(alignment: .top, spacing: 10) {
            Text(verbatim: String(hop.ttl))
                .font(.system(.subheadline, design: .monospaced).weight(.semibold))
                .foregroundStyle(isDest ? Color.accentColor : Color.secondary)
                .frame(minWidth: 22, alignment: .leading)
            VStack(alignment: .leading, spacing: 3) {
                if hop.addresses.isEmpty {
                    Text(verbatim: "* * *").font(.system(.subheadline, design: .monospaced)).foregroundStyle(.secondary)
                    Text("No answer: this hop doesn't send Time Exceeded, or drops the probe")
                        .font(.caption2).foregroundStyle(.secondary)
                }
                ForEach(hop.addresses, id: \.self) { a in
                    Text(verbatim: a).font(.system(.subheadline, design: .monospaced)).foregroundStyle(tint)
                        .textSelection(.enabled)
                    if let n = model.names[a], !n.isEmpty {
                        Text(verbatim: Self.breakAtDots(n)).font(.caption).foregroundStyle(.secondary).lineLimit(3)
                    }
                    if let asn = model.origins[a], !asn.isEmpty {
                        Text(verbatim: asn).font(.caption2.monospaced()).foregroundStyle(.secondary).lineLimit(2)
                    }
                }
                if let d = hop.destinationDetail {
                    Text(verbatim: d).font(.caption.weight(.semibold)).foregroundStyle(Color.accentColor)
                }
                if let code = unreachableCode(hop) {
                    Text(verbatim: "Unreachable: \(Self.unreachableText(code))").font(.caption.weight(.semibold)).foregroundStyle(.orange)
                }
            }
            Spacer(minLength: 8)
            Text(verbatim: hop.probes.map { $0.rttMs.map { String(format: "%.0f", $0) } ?? "*" }.joined(separator: " ") + " ms")
                .font(.system(.footnote, design: .monospaced))
                .foregroundStyle(isDest ? Color.accentColor : Color.secondary)
                .multilineTextAlignment(.trailing)
        }
        .padding(.vertical, 8)
        .accessibilityElement(children: .combine)
    }

    private func unreachableCode(_ hop: TraceHop) -> UInt8? {
        for p in hop.probes { if case let .unreachable(_, _, c) = p { return c } }
        return nil
    }

    /// Long router names wrap at their dots instead of being hyphenated mid-label
    /// ("char-ter.com"): a zero-width space after each dot gives the line breaker a better place.
    static func breakAtDots(_ name: String) -> String {
        name.replacingOccurrences(of: ".", with: ".\u{200B}")
    }

    static func unreachableText(_ code: UInt8) -> String {
        switch code {
        case 0: "network (!N)"
        case 1: "host (!H)"
        case 2: "protocol (!P)"
        case 3: "port"
        case 4: "fragmentation needed (!F)"
        case 9, 10: "prohibited (!X)"
        case 13: "administratively prohibited (!X)"
        default: "code \(code)"
        }
    }
}

// MARK: - Saved runs

extension SavedRunKind {
    static let trace = SavedRunKind(
        kind: .trace, tool: .trace,
        summary: { run, data in
            let d = JSONDecoder()
            guard let o = try? d.decode(Payload.TraceOutput.self, from: data) else { return nil }
            let reached = o.hops.last?.probes.contains { $0.kind == "destination" } == true
            let mode = (try? d.decode(Payload.TraceParams.self, from: run.parametersJSON))?.mode ?? ""
            return "\(mode) · \(o.hops.count) hops" + (reached ? "" : " · not reached")
        },
        detail: { _, data in
            guard let o = try? JSONDecoder().decode(Payload.TraceOutput.self, from: data) else { return nil }
            return AnyView(Section("Hops") {
                ForEach(o.hops, id: \.ttl) { h in
                    let addrs = Array(NSOrderedSet(array: h.probes.compactMap(\.address))) as? [String] ?? []
                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(h.ttl)  " + (addrs.isEmpty ? "* * *" : addrs.joined(separator: ", "))).font(.caption.monospaced())
                        let names = addrs.compactMap { o.names[$0] }
                        Text((names + [h.probes.map { $0.rttMs.map { String(format: "%.0f", $0) } ?? "*" }.joined(separator: " ") + " ms"]).joined(separator: " · "))
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                }
            })
        },
        tables: [CSVTable(name: "trace_hops", columns: ExportColumns.traceHops) { id, run, data in
            guard let o = try? JSONDecoder().decode(Payload.TraceOutput.self, from: data) else { return [] }
            return o.hops.flatMap { h in
                h.probes.enumerated().map { i, p in
                    [id, run.target, "\(h.ttl)", "\(i + 1)", p.kind, p.address ?? "", CSVNum.of(p.rttMs, "%.3f"),
                     p.address.flatMap { o.names[$0] } ?? "", p.address.flatMap { o.origins?[$0] } ?? ""]
                }
            }
        }])
}

/// Each hop's median round trip as a bar, tinted by the network that owns the hop (when Origin AS is on),
/// with the biggest step up called out.
struct TraceLatencyCard: View {
    let hops: [TraceHop]
    let origins: [String: String]

    private static let palette: [Color] = [.blue, .orange, .green, .purple, .pink, .teal, .yellow, .indigo]

    private func median(_ h: TraceHop) -> Double? { HopLatency.median(h.probes.compactMap(\.rttMs)) }
    private func network(_ h: TraceHop) -> String? { h.addresses.first.flatMap { origins[$0] }.flatMap { $0.isEmpty ? nil : $0 } }

    var body: some View {
        let medians = hops.map { (hop: $0.ttl, ms: median($0)) }
        let slowest = max(medians.compactMap(\.ms).max() ?? 1, 1)
        let jump = HopLatency.biggestJump(medians)
        let networks = hops.compactMap(network).reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
        VStack(alignment: .leading, spacing: 6) {
            Text("Latency by hop").font(.subheadline.weight(.semibold))
            Text(origins.isEmpty ? "Median of each hop's probes." : "Median of each hop's probes. Colour is the network that owns the hop.")
                .font(.caption).foregroundStyle(.secondary)
            ForEach(Array(hops.enumerated()), id: \.element.ttl) { i, h in
                let net = network(h)
                if let net, net != (i > 0 ? network(hops[i - 1]) : nil) {
                    Text(verbatim: net).font(.caption2.weight(.bold))
                        .foregroundStyle(Self.palette[(networks.firstIndex(of: net) ?? 0) % Self.palette.count])
                        .padding(.top, 6)
                }
                HStack(spacing: 8) {
                    Text(verbatim: String(h.ttl)).font(.caption.monospaced()).foregroundStyle(.secondary).frame(minWidth: 18, alignment: .leading)
                    if let ms = median(h) {
                        GeometryReader { g in
                            ZStack(alignment: .leading) {
                                Capsule().fill(Color(.tertiarySystemGroupedBackground))
                                Capsule().fill(net.map { Self.palette[(networks.firstIndex(of: $0) ?? 0) % Self.palette.count] } ?? Color.gray)
                                    .frame(width: max(4, g.size.width * ms / slowest))
                            }
                        }
                        .frame(height: 10)
                        .accessibilityHidden(true)
                        Text(String(format: "%.0f ms", ms)).font(.caption.monospaced()).frame(minWidth: 56, alignment: .trailing)
                    } else {
                        Text("* * *  no answer").font(.caption.monospaced()).foregroundStyle(.secondary)
                        Spacer()
                    }
                }
                .frame(minHeight: 22)
                .accessibilityElement(children: .combine)
                .accessibilityLabel("Hop \(h.ttl), " + (median(h).map { String(format: "%.0f milliseconds", $0) } ?? "no answer"))
            }
            if let j = jump {
                Group {
                    if j.persists {
                        Text("\(Text("Biggest jump: hop \(j.from) → \(j.to), +\(Int(j.deltaMs.rounded())) ms.").fontWeight(.semibold)) Later hops stay up too, so the delay is on that link, not at the destination.")
                    } else {
                        Text("\(Text("Hop \(j.to) answers slowly (+\(Int(j.deltaMs.rounded())) ms),").fontWeight(.semibold)) but later hops are back down: that router is just slow to answer traceroute, not slowing traffic.")
                    }
                }
                .font(.footnote)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background((j.persists ? Color.orange : Color.secondary).opacity(0.15), in: RoundedRectangle(cornerRadius: 12))
                .padding(.top, 6)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }
}
