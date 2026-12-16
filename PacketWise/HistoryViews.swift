import SwiftUI
import SwiftData
import PacketCore
import PacketNet
import PacketStore

// MARK: - History tab, run rows (design canvas "History & Sites")

struct RunRow: View {
    let run: Run

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: run.tool.symbol)
                .font(.body)
                .foregroundStyle(.tint)
                .frame(width: 30, height: 30)
                .background(.tint.opacity(0.18), in: RoundedRectangle(cornerRadius: 8))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text(run.tool.title).font(.subheadline.weight(.semibold))
                    Text(run.target).font(.subheadline.monospaced()).lineLimit(1).truncationMode(.middle)
                }
                HStack(spacing: 0) {
                    Text(RunSummary.line(run))
                    Text(" · ")
                    Text(run.site?.name ?? "Unfiled").foregroundStyle(run.site == nil ? .tertiary : .secondary)
                }
                .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 4)
            Text(run.startedAt, format: .dateTime.hour().minute()).font(.caption).foregroundStyle(.secondary)
        }
    }
}

/// File under a site, or unfile. Used by History's context menu.
struct FileMenu: View {
    let run: Run
    @Query(sort: \Site.name) private var sites: [Site]

    var body: some View {
        Menu("File under", systemImage: "mappin.and.ellipse") {
            ForEach(sites) { s in
                Button { run.site = s } label: {
                    if run.site == s { Label(s.name, systemImage: "checkmark") } else { Text(s.name) }
                }
            }
            if run.site != nil { Button("Unfile") { run.site = nil } }
        }
    }
}

// MARK: - History

struct HistoryTab: View {
    @Environment(\.modelContext) private var context
    @Environment(StoreHost.self) private var store
    @Query(sort: \Run.startedAt, order: .reverse) private var runs: [Run]
    @State private var filter: ToolKind?
    @State private var search = ""
    @State private var exportJob: ExportJob?

    private static let filters: [ToolKind] = [.discovery, .ping, .trace, .ports, .dns, .http, .tls, .whois, .identify, .time, .wake]

    private var shown: [Run] {
        let q = search.trimmingCharacters(in: .whitespaces)
        return runs.filter { r in
            (filter == nil || r.tool == filter)
                && (q.isEmpty || r.target.localizedCaseInsensitiveContains(q) || r.notes.localizedCaseInsensitiveContains(q)
                    || (r.site?.name.localizedCaseInsensitiveContains(q) ?? false))
        }
    }

    private var days: [(day: Date, runs: [Run])] {
        let cal = Calendar.current
        let groups = Dictionary(grouping: shown) { cal.startOfDay(for: $0.startedAt) }
        return groups.keys.sorted(by: >).map { ($0, groups[$0]!) }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            Chip("All", font: .subheadline, isOn: filter == nil, minHeight: 34) { filter = nil }
                            ForEach(Self.filters, id: \.self) { t in Chip(t.title, font: .subheadline, isOn: filter == t, minHeight: 34) { filter = t } }
                        }
                    }
                }
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets(top: 0, leading: 16, bottom: 0, trailing: 16))

                if shown.isEmpty {
                    ContentUnavailableView(runs.isEmpty ? "No runs yet" : "Nothing matches",
                                           systemImage: "clock",
                                           description: Text(runs.isEmpty ? "Every run you make is listed here, newest first." : "Try another filter or search."))
                        .listRowBackground(Color.clear)
                }
                ForEach(days, id: \.day) { group in
                    Section(Self.dayTitle(group.day)) {
                        ForEach(group.runs) { run in
                            NavigationLink(value: run) { RunRow(run: run) }
                                .swipeActions {
                                    Button("Delete", systemImage: "trash", role: .destructive) { delete(run) }
                                }
                                .contextMenu {
                                    FileMenu(run: run)
                                    Button("Delete", systemImage: "trash", role: .destructive) { delete(run) }
                                }
                        }
                    }
                }
            }
            .navigationTitle("History")
            .searchable(text: $search, prompt: "Search targets, notes, sites")
            .navigationDestination(for: Run.self) { RunDetailView(run: $0) }
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Export", systemImage: "square.and.arrow.up") {
                        exportJob = ExportJob(runs: shown, title: filter.map { "\($0.title) runs" } ?? (search.isEmpty ? "History" : "History \(search)"))
                    }
                    .disabled(shown.isEmpty)
                    .accessibilityHint("Exports the runs listed now")
                }
            }
            .sheet(item: $exportJob) { ExportSheet(job: $0) }
        }
    }

    private func delete(_ run: Run) {
        context.delete(run)
        try? context.save()
        store.noteDeletions()
    }

    static func dayTitle(_ day: Date) -> String {
        let cal = Calendar.current
        if cal.isDateInToday(day) { return "Today" }
        if cal.isDateInYesterday(day) { return "Yesterday" }
        return day.formatted(.dateTime.weekday(.abbreviated).month(.abbreviated).day())
    }
}
