import SwiftUI
import PacketCore
import PacketNet

// MARK: - The app shell: direction A, "Toolbox" (design canvas "PacketWise UI directions")

struct RootView: View {
    var body: some View {
        TabView {
            Tab("Tools", systemImage: "square.grid.2x2") { ToolsHome() }
            Tab("Sites", systemImage: "mappin.and.ellipse") {
                PlaceholderTab(title: "Sites", symbol: "mappin.and.ellipse",
                               text: "File scans and checks under a site, and compare visits over time.")
            }
            Tab("History", systemImage: "clock") {
                PlaceholderTab(title: "History", symbol: "clock",
                               text: "Every run you make will be listed here, newest first.")
            }
            Tab("Calcs", systemImage: "function") {
                PlaceholderTab(title: "Calcs", symbol: "function",
                               text: "Subnet calculator, route summarization and VLSM planner, IPv4 and IPv6.")
            }
        }
        .modifier(AppSettingsModifier())
    }
}

// MARK: - Tools

enum ToolID: String, CaseIterable, Identifiable, Hashable {
    case discover, ping, trace, ports, dns, identify, tls, whois, subnet
    var id: Self { self }

    var title: String {
        switch self {
        case .discover: "Discover"
        case .ping: "Ping"
        case .trace: "Trace"
        case .ports: "Ports"
        case .dns: "DNS"
        case .identify: "Identify"
        case .tls: "TLS"
        case .whois: "Whois"
        case .subnet: "Subnet"
        }
    }

    var symbol: String {
        switch self {
        case .discover: "antenna.radiowaves.left.and.right"
        case .ping: "waveform.path.ecg"
        case .trace: "point.3.connected.trianglepath.dotted"
        case .ports: "rectangle.split.3x3"
        case .dns: "globe"
        case .identify: "magnifyingglass"
        case .tls: "lock.shield"
        case .whois: "doc.text.magnifyingglass"
        case .subnet: "number"
        }
    }

    /// Built and usable today; the rest show a "coming" screen.
    var isAvailable: Bool { self == .discover }

    static let diagnose: [ToolID] = [.discover, .ping, .trace, .ports, .dns, .identify]
    static let inspect: [ToolID] = [.tls, .whois, .subnet]
}

struct ToolsHome: View {
    @State private var iface: NetworkInterface? = NetworkInterface.primary()
    @State private var showSettings = false
    @ScaledMetric(relativeTo: .body) private var tileMinWidth: CGFloat = 104

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    NetworkCard(iface: iface)
                    ToolSection(title: "Diagnose", tools: ToolID.diagnose, minWidth: tileMinWidth)
                    ToolSection(title: "Inspect & plan", tools: ToolID.inspect, minWidth: tileMinWidth)
                }
                .padding(16)
            }
            .background(Color(.systemGroupedBackground))
            .navigationTitle("Tools")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button { showSettings = true } label: { Image(systemName: "gearshape") }
                        .accessibilityLabel("Settings")
                }
            }
            .navigationDestination(for: ToolID.self) { tool in
                switch tool {
                case .discover: DiscoverView()
                default: ComingSoonView(tool: tool)
                }
            }
            .refreshable { iface = NetworkInterface.primary() }
            .sheet(isPresented: $showSettings) { SettingsView() }
        }
    }
}

struct NetworkCard: View {
    let iface: NetworkInterface?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let i = iface {
                HStack(spacing: 8) {
                    Circle().fill(.green).frame(width: 10, height: 10).accessibilityHidden(true)
                    Text("Wi-Fi · \(i.name)").font(.subheadline.weight(.semibold))
                }
                let prefix = Text("/\(i.prefixLength)").foregroundStyle(.secondary)
                Text("\(IPv4.string(i.address))\(prefix)")
                    .font(.system(.title2, design: .monospaced).weight(.medium))
                Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
                    GridRow {
                        Text("Network").foregroundStyle(.secondary)
                        Text(IPv4.string(i.network)).font(.system(.footnote, design: .monospaced))
                    }
                    GridRow {
                        Text("Broadcast").foregroundStyle(.secondary)
                        Text(IPv4.string(i.broadcast)).font(.system(.footnote, design: .monospaced))
                    }
                }
                .font(.footnote)
            } else {
                HStack(spacing: 8) {
                    Circle().fill(.orange).frame(width: 10, height: 10).accessibilityHidden(true)
                    Text("Not on Wi-Fi").font(.subheadline.weight(.semibold))
                }
                Text("Join a Wi-Fi network to scan it. Pull down to refresh.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
        .accessibilityElement(children: .combine)
    }
}

struct ToolSection: View {
    let title: String
    let tools: [ToolID]
    let minWidth: CGFloat

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title.uppercased())
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.secondary)
                .padding(.leading, 4)
            LazyVGrid(columns: [GridItem(.adaptive(minimum: minWidth), spacing: 10)], spacing: 10) {
                ForEach(tools) { tool in
                    NavigationLink(value: tool) { ToolTile(tool: tool) }
                        .buttonStyle(.plain)
                }
            }
        }
    }
}

struct ToolTile: View {
    let tool: ToolID

    var body: some View {
        VStack(spacing: 6) {
            Image(systemName: tool.symbol)
                .font(.title2)
                .foregroundStyle(tool.isAvailable ? AnyShapeStyle(.tint) : AnyShapeStyle(.secondary))
            Text(tool.title).font(.subheadline.weight(.semibold))
            if !tool.isAvailable {
                Text("Soon").font(.caption2).foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, minHeight: 92)
        .padding(.vertical, 6)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
        .contentShape(RoundedRectangle(cornerRadius: 18))
        .accessibilityLabel(tool.isAvailable ? tool.title : "\(tool.title), coming soon")
    }
}

struct ComingSoonView: View {
    let tool: ToolID

    var body: some View {
        ContentUnavailableView(tool.title, systemImage: tool.symbol,
                               description: Text("This tool is on the way."))
            .navigationTitle(tool.title)
            .navigationBarTitleDisplayMode(.inline)
    }
}

struct PlaceholderTab: View {
    let title: String
    let symbol: String
    let text: String

    var body: some View {
        NavigationStack {
            ContentUnavailableView(title, systemImage: symbol, description: Text(text))
                .navigationTitle(title)
        }
    }
}
