import SwiftUI
import UIKit
import Network
import Synchronization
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
            Tab("Calcs", systemImage: "function") { CalcsView() }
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
    var isAvailable: Bool { [.discover, .ping, .trace, .ports, .dns, .subnet].contains(self) }

    static let diagnose: [ToolID] = [.discover, .ping, .trace, .ports, .dns, .identify]
    static let inspect: [ToolID] = [.tls, .whois, .subnet]
}

struct ToolsHome: View {
    @State private var snapshot: NetworkSnapshot = .empty
    @State private var showSettings = false
    @ScaledMetric(relativeTo: .body) private var tileMinWidth: CGFloat = 104
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    NetworkCard(snapshot: snapshot)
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
                case .ping: PingView(defaultTarget: snapshot.gateways.first ?? "")
                case .subnet: SubnetCalcScreen()
                case .dns: DNSView(systemResolvers: snapshot.dnsServers)
                case .trace: TraceView()
                case .ports: PortsView(defaultTarget: snapshot.gateways.first ?? "")
                default: ComingSoonView(tool: tool)
                }
            }
            .task { snapshot = await NetworkSnapshot.current() }
            .task {   // follow the network: Wi-Fi joined, cable plugged in, cellular hand-off
                for await _ in NetworkChanges.stream() {
                    snapshot = await NetworkSnapshot.current()
                    try? await Task.sleep(for: .seconds(2))   // DHCP can land just after the path flips
                    snapshot = await NetworkSnapshot.current()
                }
            }
            .onChange(of: scenePhase) { _, phase in
                if phase == .active { Task { snapshot = await NetworkSnapshot.current() } }
            }
            .refreshable { snapshot = await NetworkSnapshot.current() }
            .sheet(isPresented: $showSettings) { SettingsView() }
        }
    }
}

/// Network path changes (interface up or down, a different network) as an async stream.
/// The first update NWPathMonitor delivers is the current path, so it's dropped.
enum NetworkChanges {
    static func stream() -> AsyncStream<Void> {
        AsyncStream { continuation in
            let monitor = NWPathMonitor()
            let first = Mutex(true)
            monitor.pathUpdateHandler = { _ in
                let skip = first.withLock { value in defer { value = false }; return value }
                if !skip { continuation.yield() }
            }
            continuation.onTermination = { _ in monitor.cancel() }
            monitor.start(queue: DispatchQueue(label: "PacketWise.pathMonitor"))
        }
    }
}

struct NetworkCard: View {
    let snapshot: NetworkSnapshot
    @State private var publicIP: String?
    @State private var publicState: PublicState = .idle

    private enum PublicState { case idle, checking, failed }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let v4 = snapshot.ipv4 {
                HStack(spacing: 8) {
                    Circle().fill(.green).frame(width: 10, height: 10).accessibilityHidden(true)
                    Text("\(snapshot.kind.rawValue) · \(v4.name)").font(.subheadline.weight(.semibold))
                }
                let prefix = Text("/\(v4.prefixLength)").foregroundStyle(.secondary)
                Text("\(IPv4.string(v4.address))\(prefix)")
                    .font(.system(.title2, design: .monospaced).weight(.medium))
                    .textSelection(.enabled)
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 6) {
                    row("Gateway", snapshot.gateways.first ?? "—")
                    row("DNS", snapshot.dnsServers.isEmpty ? "—" : snapshot.dnsServers.prefix(3).joined(separator: ", "))
                    row("IPv6", ipv6Summary)
                    GridRow {
                        Text("Public").foregroundStyle(.secondary)
                        publicValue
                    }
                }
                .font(.footnote)
            } else {
                HStack(spacing: 8) {
                    Circle().fill(.orange).frame(width: 10, height: 10).accessibilityHidden(true)
                    Text(snapshot.kind == .cellular ? "Cellular only" : "Not on a local network")
                        .font(.subheadline.weight(.semibold))
                }
                Text("Join Wi-Fi or plug in Ethernet to use the local tools. Pull down to refresh.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
        .onChange(of: snapshot.ipv4) {   // a different network makes the old public IP wrong
            publicIP = nil
            publicState = .idle
        }
    }

    private var ipv6Summary: String {
        if let g = snapshot.ipv6.first(where: { $0.scope == .global }) { return "\(g.address)/\(g.prefixLength)" }
        if let u = snapshot.ipv6.first(where: { $0.scope == .uniqueLocal }) { return "\(u.address)/\(u.prefixLength) (ULA)" }
        return snapshot.ipv6.isEmpty ? "none" : "link-local only"
    }

    @ViewBuilder private var publicValue: some View {
        if let publicIP {
            Text(publicIP).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
        } else {
            Button {
                Task { await checkPublic() }
            } label: {
                switch publicState {
                case .idle: Text("Check")
                case .checking: Text("Checking…")
                case .failed: Text("Couldn't check · retry")
                }
            }
            .font(.footnote.weight(.semibold))
            .disabled(publicState == .checking)
            .accessibilityHint("Asks Cloudflare at 1.1.1.1 for this network's public address")
        }
    }

    private func row(_ label: String, _ value: String) -> some View {
        GridRow {
            Text(label).foregroundStyle(.secondary)
            Text(value).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
        }
    }

    private func checkPublic() async {
        publicState = .checking
        do {
            publicIP = try await PublicAddress.lookup()
            publicState = .idle
        } catch {
            publicState = .failed
        }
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

// MARK: - Clear button

/// Every editable text field gets an ✕ that clears it, shown only when there's text.
struct ClearButton: ViewModifier {
    @Binding var text: String

    func body(content: Content) -> some View {
        HStack(spacing: 4) {
            content
            if !text.isEmpty {
                Button { text = "" } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.secondary)
                        .frame(minWidth: 32, minHeight: 32)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Clear")
            }
        }
    }
}

/// The same for multi-line editors: the ✕ sits in the top-right corner.
struct ClearButtonCorner: ViewModifier {
    @Binding var text: String

    func body(content: Content) -> some View {
        content.overlay(alignment: .topTrailing) {
            if !text.isEmpty {
                Button { text = "" } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.body)
                        .foregroundStyle(.secondary)
                        .frame(minWidth: 44, minHeight: 44)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Clear")
            }
        }
    }
}

extension View {
    func clearButton(_ text: Binding<String>) -> some View { modifier(ClearButton(text: text)) }
    func clearButtonCorner(_ text: Binding<String>) -> some View { modifier(ClearButtonCorner(text: text)) }
}

// MARK: - Run button and keyboard

/// Hides the keyboard wherever it is.
@MainActor func hideKeyboard() {
    UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
}

/// The tools' bottom button: a centered capsule sized to its label, not the full width. Running
/// a tool also hides the keyboard so the results are in view.
struct ActionButton: View {
    let title: String
    var isStop = false
    var disabled = false
    let action: () -> Void

    var body: some View {
        Button {
            hideKeyboard()
            action()
        } label: {
            Text(title)
                .font(.headline)
                .padding(.horizontal, 32)
                .frame(minWidth: 180, minHeight: 50)
        }
        .buttonStyle(.borderedProminent)
        .buttonBorderShape(.capsule)
        .tint(isStop ? .red : .accentColor)
        .disabled(disabled)
        .frame(maxWidth: .infinity)
        .padding(.bottom, 8)
    }
}

/// A "hide keyboard" key above the keyboard, for screens with text fields.
struct KeyboardDone: ViewModifier {
    func body(content: Content) -> some View {
        content.toolbar {
            ToolbarItemGroup(placement: .keyboard) {
                Spacer()
                Button { hideKeyboard() } label: {
                    Label("Hide keyboard", systemImage: "keyboard.chevron.compact.down")
                }
            }
        }
    }
}

extension View {
    func keyboardDone() -> some View { modifier(KeyboardDone()) }
}
