import SwiftUI
import PacketCore
import PacketStore

/// Everything History, Run detail and exports need to know about one kind of saved run.
///
/// Each tool declares its own entry next to its screen (`extension SavedRunKind { static let … }`),
/// so a new tool adds its screen file, one line to `all`, a `ToolID` case and a `ToolKind` case.
@MainActor
struct SavedRunKind {
    let kind: ToolKind
    let tool: ToolID
    /// Offered as a History filter.
    var filterable = true
    /// One line for History rows and the runs CSV, read from the saved output; nil when there's nothing to say.
    var summary: (_ run: Run, _ output: Data) -> String? = { _, _ in nil }
    /// The results part of Run detail, as list sections; nil when the output can't be read.
    var detail: (_ run: Run, _ output: Data) -> AnyView? = { _, _ in nil }
    /// The CSV tables this kind adds to an export.
    var tables: [CSVTable] = []

    /// In Tools-screen order, which is also the order of History filters and export tables.
    static let all: [SavedRunKind] = [.discovery, .ping, .trace, .ports, .dns, .identify, .wake,
                                      .http, .tls, .whois, .time, .calculator]

    static func of(_ kind: ToolKind) -> SavedRunKind? { all.first { $0.kind == kind } }

    static let calculator = SavedRunKind(kind: .calculator, tool: .subnet, filterable: false)
}

/// One CSV file in an export: its name (no extension), header, and the rows one run adds.
struct CSVTable {
    let name: String
    let columns: [String]
    let rows: @MainActor (_ id: String, _ run: Run, _ output: Data) -> [[String]]
}

/// Number formatting shared by the CSV tables: empty when there's no value.
enum CSVNum {
    static func of(_ d: Double?, _ f: String = "%.1f") -> String { d.map { String(format: f, $0) } ?? "" }
    static func of(_ i: (some BinaryInteger)?) -> String { i.map { "\($0)" } ?? "" }
}

/// A saved-run result view sitting full width in a List.
extension View {
    func runDetailSection() -> AnyView {
        AnyView(Section { self.listRowInsets(EdgeInsets()).listRowBackground(Color.clear) })
    }
}
