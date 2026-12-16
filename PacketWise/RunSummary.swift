import SwiftUI
import PacketStore

// MARK: - What each saved run is called and how it sums up in one line (details per tool: SavedRuns.swift)

@MainActor
extension ToolKind {
    var toolID: ToolID? { SavedRunKind.of(self)?.tool }
    var title: String { toolID?.title ?? "Run" }
    var symbol: String { toolID?.symbol ?? "questionmark.circle" }
}

@MainActor
enum RunSummary {
    static func line(_ run: Run) -> String {
        var s = run.outputJSON.flatMap { data in SavedRunKind.of(run.tool)?.summary(run, data) } ?? ""
        switch run.status {
        case .cancelled: s += s.isEmpty ? "Stopped" : " · stopped"
        case .failed: s = "Failed" + (run.errorText.map { ": \($0)" } ?? "")
        case .running: s = "Running"
        case .completed: break
        }
        return s
    }
}
