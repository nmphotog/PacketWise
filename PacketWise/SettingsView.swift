import SwiftUI
import PacketCore
import PacketNet

// MARK: - Display preferences (UserDefaults, not the database: they're display aids, not data)

enum AppearanceChoice: String, CaseIterable, Identifiable {
    case system, light, dark
    var id: Self { self }
    var label: String {
        switch self {
        case .system: "System"
        case .light: "Light"
        case .dark: "Dark"
        }
    }
    var colorScheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }
}

enum TextSizeChoice: String, CaseIterable, Identifiable {
    case system, standard, large, larger, largest
    var id: Self { self }
    var label: String {
        switch self {
        case .system: "System"
        case .standard: "Standard"
        case .large: "Large"
        case .larger: "Larger"
        case .largest: "Largest"
        }
    }
    var size: DynamicTypeSize? {
        switch self {
        case .system: nil
        case .standard: .large
        case .large: .xLarge
        case .larger: .xxLarge
        case .largest: .xxxLarge
        }
    }
}

/// Applies the in-app theme and text size, independent of the phone's settings.
struct AppSettingsModifier: ViewModifier {
    @AppStorage("appearance") private var appearance: AppearanceChoice = .system
    @AppStorage("textSize") private var textSize: TextSizeChoice = .system

    func body(content: Content) -> some View {
        if let size = textSize.size {
            content.preferredColorScheme(appearance.colorScheme).dynamicTypeSize(size)
        } else {
            content.preferredColorScheme(appearance.colorScheme)
        }
    }
}

struct SettingsView: View {
    @AppStorage("appearance") private var appearance: AppearanceChoice = .system
    @AppStorage("textSize") private var textSize: TextSizeChoice = .system
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section("Appearance") {
                    Picker("Theme", selection: $appearance) {
                        ForEach(AppearanceChoice.allCases) { Text($0.label).tag($0) }
                    }
                    .pickerStyle(.segmented)
                }

                Section {
                    Picker("Text size", selection: $textSize) {
                        ForEach(TextSizeChoice.allCases) { Text($0.label).tag($0) }
                    }
                } header: {
                    Text("Text")
                } footer: {
                    Text("System follows the text size set on this device.")
                }

                Section {
                    NavigationLink("Data & privacy") { DataPrivacyView() }
                }

                Section("About") {
                    LabeledContent("Version", value: Self.version)
                    LabeledContent("Build", value: Self.build)
                        .monospaced()
                        .textSelection(.enabled)
                    Text("© 2026 EpiGlyph LLC").foregroundStyle(.secondary)
                }

                #if DEBUG
                Section("Developer") {
                    NavigationLink("Feasibility spike") {
                        SpikeView(defaultGateway: NetworkInterface.primary().map { IPv4.string($0.network &+ 1) } ?? "")
                    }
                }
                #endif
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
        }
        .modifier(AppSettingsModifier())
    }

    /// <short commit>.<commit count>, written into Info.plist by the "Build text from git" phase.
    private static var build: String {
        let info = Bundle.main.infoDictionary
        let id = info?["PWCommitID"] as? String ?? "unknown"
        let n = info?["PWCommitCount"] as? String ?? "?"
        return "\(id).\(n)"
    }

    private static var version: String {
        let info = Bundle.main.infoDictionary
        let v = info?["CFBundleShortVersionString"] as? String ?? "?"
        let b = info?["CFBundleVersion"] as? String ?? "?"
        return "\(v) (\(b))"
    }
}
