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
        case list = "List", map = "Map"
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
                .frame(width: 160)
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
            NetworkMapView(hosts: model.hosts)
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

// MARK: - Map

struct NetworkMapView: View {
    let hosts: [DiscoveredHost]

    var body: some View {
        GeometryReader { geo in
            let center = CGPoint(x: geo.size.width / 2, y: geo.size.height / 2)
            let hub = hosts.first(where: \.isThisDevice) ?? hosts[0]
            let others = hosts.filter { $0.id != hub.id }
            let radius = max(70, min(geo.size.width, geo.size.height) / 2 - 50)
            let points: [CGPoint] = others.indices.map { i in
                let angle = Double(i) / Double(max(others.count, 1)) * 2 * .pi - .pi / 2
                return CGPoint(x: center.x + radius * cos(angle), y: center.y + radius * sin(angle))
            }

            ZStack {
                Path { p in
                    for pt in points { p.move(to: center); p.addLine(to: pt) }
                }
                .stroke(Color.secondary.opacity(0.35), lineWidth: 1)

                NodeView(host: hub, prominent: true).position(center)
                ForEach(Array(others.enumerated()), id: \.element.id) { i, h in
                    NodeView(host: h, prominent: false).position(points[i])
                }
            }
        }
        .padding(24)
    }
}

private struct NodeView: View {
    let host: DiscoveredHost
    let prominent: Bool

    var body: some View {
        VStack(spacing: 3) {
            Image(systemName: host.symbol)
                .font(.system(size: prominent ? 22 : 14))
                .foregroundStyle(.white)
                .frame(width: prominent ? 48 : 32, height: prominent ? 48 : 32)
                .background(Circle().fill(host.isThisDevice ? Color.accentColor : Color.gray))
            Text(host.ip)
                .font(.caption2.monospacedDigit())
            if host.hostname != nil || prominent {
                Text(host.displayName)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .frame(maxWidth: 90)
            }
        }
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
