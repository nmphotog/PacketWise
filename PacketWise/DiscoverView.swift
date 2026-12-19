import SwiftUI
import UIKit
import PacketCore
import PacketNet
import PacketStore

/// The Discover tool: subnet sweep, list and map. Pushed from the Tools home.
struct DiscoverView: View {
    @State private var model = ScannerModel()
    @Environment(\.scenePhase) private var scenePhase
    @State private var mode: Mode = .list
    @State private var showAdvanced = false
    @AppStorage("discover.tcp") private var useTCP = true
    @AppStorage("discover.udp") private var useUDP = false

    enum Mode: String, CaseIterable, Identifiable {
        case list = "List", subnet = "Subnet"
        var id: Self { self }
    }

    var body: some View {
        VStack(spacing: 0) {
            header
            LocalNetworkBanner().padding(.horizontal, 16).padding(.bottom, 8)
            if let c = model.silentCheck { silentBanner(c) } else { advanced }
            Divider()
            content
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle("Discover")
        .siteChip()
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                Picker("View", selection: $mode) {
                    ForEach(Mode.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .frame(width: 170)
            }
            ToolbarItem(placement: .primaryAction) {
                Button { model.toggle() } label: {
                    Label(model.isScanning ? "Stop" : "Scan",
                          systemImage: model.isScanning ? "stop.fill" : "arrow.clockwise")
                }
            }
        }
        .task {
            model.options = Discovery.Options(tcp: useTCP, udp: useUDP)
            model.start()
        }
        // Like the other tools, a scan stops when you leave, so it never competes with them.
        .onDisappear { if model.isScanning { model.stop() } }
        // iOS suspends the app soon after it leaves the screen and may reclaim its sockets; stop cleanly and save the run as stopped.
        .onChange(of: scenePhase) { _, phase in if phase == .background { if model.isScanning { model.stop() } } }
        .onChange(of: useTCP) { model.options.tcp = useTCP }
        .onChange(of: useUDP) { model.options.udp = useUDP }
    }

    private var header: some View {
        HStack(spacing: 12) {
            Image(systemName: "network")
                .font(.title2)
                .foregroundStyle(.tint)
            VStack(alignment: .leading, spacing: 2) {
                if let i = model.interface {
                    Text("\(IPv4.string(i.address)) · \(i.cidr)")
                        .font(.headline)
                        .monospacedDigit()
                } else {
                    Text("Local Network").font(.headline)
                }
                Text(model.status)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            Spacer()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .overlay(alignment: .bottom) {
            if model.isScanning && model.silentCheck == nil {
                ProgressView(value: model.progress)
            }
        }
    }

    /// Which probes follow ping. Applies to the next scan.
    private var advanced: some View {
        DisclosureGroup(isExpanded: $showAdvanced) {
            VStack(alignment: .leading, spacing: 8) {
                Toggle("TCP check (10 common ports)", isOn: $useTCP)
                Toggle("UDP check (port 33434, traceroute style)", isOn: $useUDP)
                Text("Run on addresses that ignored ping. A host counts as found if a TCP port accepts or resets, or if UDP draws an ICMP port-unreachable. Changes apply to the next scan.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .font(.subheadline)
            .padding(.top, 8)
        } label: {
            let head = Text("Advanced").fontWeight(.semibold).foregroundStyle(.tint)
            let rest = Text(useTCP || useUDP ? "Ping, then \(Discovery.Options(tcp: useTCP, udp: useUDP).label)" : "Ping only").foregroundStyle(.secondary)
            Text("\(head)  \(rest)").font(.footnote)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
    }

    /// Shown while the background TCP pass runs, so it's never a silent wait.
    private func silentBanner(_ c: ScannerModel.SilentCheck) -> some View {
        HStack(spacing: 12) {
            ProgressView().controlSize(.small)
            VStack(alignment: .leading, spacing: 4) {
                Text("Checking \(c.total) silent addresses (\(c.methods))")
                    .font(.subheadline.weight(.semibold))
                Text("\(c.done) of \(c.total) · \(c.found == 0 ? "none found yet" : "\(c.found) found that ignore ping")")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                ProgressView(value: Double(c.done), total: Double(max(c.total, 1)))
            }
            Button("Stop") { model.stop() }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .frame(minHeight: 44)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(Color.accentColor.opacity(0.12))
        .accessibilityElement(children: .contain)
        .transition(.move(edge: .top).combined(with: .opacity))
    }

    @ViewBuilder
    private var content: some View {
        if model.hosts.isEmpty {
            VStack(spacing: 8) {
                Image(systemName: "antenna.radiowaves.left.and.right")
                    .font(.largeTitle)
                    .imageScale(.large)
                    .foregroundStyle(.secondary)
                Text(model.isScanning ? "Looking for devices…" : "No devices found")
                    .foregroundStyle(.secondary)
            }
        } else if mode == .list {
            hostList
        } else {
            SubnetGridView(hosts: model.hosts, interface: model.interface)
        }
    }

    private var hostList: some View {
        List(model.hosts) { h in
            NavigationLink {
                IdentifyView(target: h.ip, bonjourName: h.bonjourName, bonjourTypes: h.services)
            } label: {
            HStack(spacing: 12) {
                Image(systemName: h.symbol)
                    .font(.title3)
                    .foregroundStyle(h.isThisDevice ? Color.accentColor : Color.secondary)
                    .frame(width: 28)
                VStack(alignment: .leading, spacing: 2) {
                    Text(h.ip)
                        .font(.body.monospacedDigit())
                    Text(h.displayName)
                        .font(.subheadline)
                        .foregroundStyle(h.hasName ? Color.primary : Color.secondary)
                        .lineLimit(1)
                    if let details = h.details {
                        Text(verbatim: details)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                    if let method = h.foundBy {
                        Text("No ping · found by \(method.rawValue)")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.orange)
                            .padding(.horizontal, 6).padding(.vertical, 2)
                            .background(Color.orange.opacity(0.15), in: Capsule())
                    }
                }
                Spacer()
                Text(h.latency.map { String(format: "%.0f ms", $0) } ?? "—")
                    .font(.subheadline.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            }
            .disabled(h.isThisDevice)
            .contextMenu {
                Button {
                    UIPasteboard.general.string = h.ip
                } label: {
                    Label("Copy IP Address", systemImage: "doc.on.doc")
                }
            }
        }
        .listStyle(.plain)
        .refreshable { await model.refresh() }
    }
}

// MARK: - Saved runs

extension SavedRunKind {
    static let discovery = SavedRunKind(
        kind: .discovery, tool: .discover,
        summary: { _, data in
            guard let o = try? JSONDecoder().decode(Payload.DiscoverOutput.self, from: data) else { return nil }
            let n = o.hosts.count
            return "\(n) host\(n == 1 ? "" : "s")"
        },
        detail: { _, data in
            guard let o = try? JSONDecoder().decode(Payload.DiscoverOutput.self, from: data) else { return nil }
            return AnyView(Section("Hosts") {
                ForEach(o.hosts, id: \.address) { h in
                    VStack(alignment: .leading, spacing: 1) {
                        HStack {
                            Text(h.address).font(.subheadline.monospaced())
                            Text(h.bonjourName ?? h.netbiosName ?? h.name ?? (h.thisDevice ? "This device" : "Unknown"))
                                .font(.subheadline).lineLimit(1)
                            Spacer()
                            if let l = h.latencyMs { Text(String(format: "%.0f ms", l)).font(.caption.monospaced()).foregroundStyle(.secondary) }
                        }
                        let extra = BonjourCatalog.labels(for: h.services).prefix(3) + [h.workgroup, h.mac, h.foundBy.map { "found by \($0)" }].compactMap { $0 }
                        if !extra.isEmpty { Text(extra.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary) }
                    }
                }
            })
        },
        tables: [CSVTable(name: "discover_hosts", columns: ExportColumns.discoverHosts) { id, _, data in
            guard let o = try? JSONDecoder().decode(Payload.DiscoverOutput.self, from: data) else { return [] }
            return o.hosts.map { h in
                [id, h.address, h.name ?? "", h.bonjourName ?? "", h.netbiosName ?? "", h.workgroup ?? "", h.mac ?? "",
                 h.services.joined(separator: " "), CSVNum.of(h.latencyMs), h.foundBy ?? "", CSVNum.of(h.ttl), h.thisDevice ? "yes" : ""]
            }
        }])
}

// MARK: - Subnet map: every address of the scanned /24s, filled where something answered

struct SubnetGridView: View {
    let hosts: [DiscoveredHost]
    let interface: NetworkInterface?
    @State private var gateway: UInt32?
    @State private var selected: UInt32?

    private var used: Set<UInt32> { Set(hosts.map(\.address)) }

    var body: some View {
        if let i = interface {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    ForEach(SubnetMap.blocks(i), id: \.self) { block(i, $0) }
                    if let a = selected, let h = hosts.first(where: { $0.address == a }) { detail(h) }
                    legend
                }
                .padding(16)
            }
            .background(Color(.systemGroupedBackground))
            .task { gateway = await NetworkSnapshot.current().gateway4.flatMap(IPv4Address.parse) }
        } else {
            ContentUnavailableView("No subnet", systemImage: "square.grid.4x3.fill",
                                   description: Text("Join Wi-Fi or plug in Ethernet, then scan."))
        }
    }

    private func block(_ i: NetworkInterface, _ base: UInt32) -> some View {
        let cells = (0..<256).map { SubnetMap.cell(base + UInt32($0), in: i, used: used, gateway: gateway) }
        let inUse = cells.filter { $0 == .used || $0 == .gateway || $0 == .me }.count
        let free = cells.filter { $0 == .free }.count
        let run = SubnetMap.longestFreeRun(block: base, in: i, used: used, gateway: gateway)
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Text(verbatim: IPv4.string(base) + "/24").font(.subheadline.monospaced().weight(.semibold))
                Spacer()
                Text("\(inUse) in use · \(free) free").font(.caption).foregroundStyle(.secondary)
            }
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 2), count: 16), spacing: 2) {
                ForEach(0..<256, id: \.self) { n in
                    let a = base + UInt32(n)
                    cellView(cells[n], selected: selected == a)
                        .onTapGesture { if used.contains(a) || a == i.address { selected = a } }
                }
            }
            // The selection ring is drawn once, above every cell: drawn on its own cell, the
            // cells painted after it (right and below) covered its edges.
            .overlayPreferenceValue(SelectedCellKey.self) { anchor in
                GeometryReader { g in
                    if let anchor {
                        let r = g[anchor]
                        RoundedRectangle(cornerRadius: 5)
                            .stroke(Color.primary, lineWidth: 1.5)
                            .frame(width: r.width + 6, height: r.height + 6)
                            .position(x: r.midX, y: r.midY)
                    }
                }
                .allowsHitTesting(false)
                .animation(.snappy(duration: 0.2), value: selected)
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(gridLabel(i, base, inUse: inUse, free: free))
            if let (lo, hi) = run, hi > lo {
                Text("Longest free run: \(IPv4.string(lo)) – \(IPv4.string(hi)) (\(hi - lo + 1) addresses)")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .card()
    }

    private func cellView(_ c: SubnetMap.Cell, selected: Bool) -> some View {
        SubnetCellSwatch(cell: c, cornerRadius: 3)
            // Report this cell's bounds when selected; the grid draws the ring (outside, with a gap, so it shows on any fill).
            .anchorPreference(key: SelectedCellKey.self, value: .bounds) { selected ? $0 : nil }
            .aspectRatio(1, contentMode: .fit)
    }

    private func gridLabel(_ i: NetworkInterface, _ base: UInt32, inUse: Int, free: Int) -> String {
        var parts = ["\(IPv4.string(base)) slash 24: \(inUse) in use, \(free) free."]
        if let g = gateway, g & 0xFFFF_FF00 == base { parts.append("Gateway \(IPv4.string(g)).") }
        if i.address & 0xFFFF_FF00 == base { parts.append("This phone \(IPv4.string(i.address)).") }
        parts.append("The List view names each host.")
        return parts.joined(separator: " ")
    }

    private func detail(_ h: DiscoveredHost) -> some View {
        NavigationLink {
            IdentifyView(target: h.ip, bonjourName: h.bonjourName, bonjourTypes: h.services)
        } label: {
            HStack(spacing: 10) {
                Image(systemName: h.symbol).foregroundStyle(.tint)
                VStack(alignment: .leading, spacing: 2) {
                    Text(h.ip).font(.body.monospacedDigit())
                    Text(h.displayName).font(.footnote).foregroundStyle(.secondary)
                }
                Spacer()
                if let l = h.latency { Text(String(format: "%.0f ms", l)).font(.caption.monospaced()).foregroundStyle(.secondary) }
                Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .card(padding: 14)
        }
        .buttonStyle(.plain)
    }

    private var legend: some View {
        HStack(spacing: 14) {
            key(.gateway, "Gateway")
            key(.used, "Answered")
            key(.me, "This phone")
            key(.free, "Free")
        }
        .font(.caption2).foregroundStyle(.secondary)
        .accessibilityHidden(true)
    }

    private func key(_ c: SubnetMap.Cell, _ title: String) -> some View {
        HStack(spacing: 5) { SubnetCellSwatch(cell: c, cornerRadius: 3).frame(width: 14, height: 14); Text(title) }
    }
}

/// The selected cell's bounds, passed up to the grid so the ring is drawn above all cells.
private struct SelectedCellKey: PreferenceKey {
    static var defaultValue: Anchor<CGRect>? { nil }
    static func reduce(value: inout Anchor<CGRect>?, nextValue: () -> Anchor<CGRect>?) { value = value ?? nextValue() }
}

/// One subnet cell: colour plus a mark, so the gateway and this phone don't rely on colour alone.
/// Marks scale with the cell (16 flexible columns), not with Dynamic Type, so they never overflow.
struct SubnetCellSwatch: View {
    let cell: SubnetMap.Cell
    let cornerRadius: CGFloat

    var body: some View {
        RoundedRectangle(cornerRadius: cornerRadius)
            .fill(fill)
            .overlay(RoundedRectangle(cornerRadius: cornerRadius).strokeBorder(
                cell == .reserved ? AnyShapeStyle(Color.secondary.opacity(0.5)) : AnyShapeStyle(Color.clear),
                style: StrokeStyle(lineWidth: 1, dash: [2, 2])))
            .overlay { GeometryReader { g in mark(g.size.width).position(x: g.size.width / 2, y: g.size.height / 2) } }
    }

    private var fill: AnyShapeStyle {
        switch cell {
        case .me: AnyShapeStyle(Color.primary)        // white in dark, black in light
        case .gateway: AnyShapeStyle(Color.green)
        case .used: AnyShapeStyle(Color.blue.opacity(0.65))
        case .free: AnyShapeStyle(Color(.tertiarySystemGroupedBackground))
        case .reserved, .outside: AnyShapeStyle(Color.clear)
        }
    }

    @ViewBuilder private func mark(_ w: CGFloat) -> some View {
        switch cell {
        case .gateway:
            Text(verbatim: "G").font(.system(size: w * 0.62, weight: .heavy, design: .rounded))
                .foregroundStyle(Color.black.opacity(0.75))
        case .me:
            Circle().fill(Color(.systemBackground)).frame(width: w * 0.42, height: w * 0.42)
        default:
            EmptyView()
        }
    }
}
