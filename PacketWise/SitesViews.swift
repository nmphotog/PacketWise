import SwiftUI
import SwiftData
import PacketCore
import PacketNet
import PacketStore

// MARK: - Sites

struct SitesTab: View {
    @Environment(\.modelContext) private var context
    @Query(sort: \Site.name) private var sites: [Site]
    @Query private var runs: [Run]
    @State private var naming = false
    @State private var newName = ""
    @State private var path = NavigationPath()

    var body: some View {
        NavigationStack(path: $path) {
            List {
                Section { CurrentSiteCard { path.append($0) } }
                    .listRowInsets(EdgeInsets()).listRowBackground(Color.clear)
                if sites.isEmpty {
                    ContentUnavailableView {
                        Label("No sites yet", systemImage: "mappin.and.ellipse")
                    } description: {
                        Text("Sites are optional. File runs under a site to compare visits: what's new, what's gone, what changed.")
                    } actions: {
                        Button("New site") { naming = true }
                    }
                    .listRowBackground(Color.clear)
                } else {
                    Section {
                        ForEach(sites) { site in
                            NavigationLink(value: site) { SiteRow(site: site) }
                        }
                    }
                }
                Section {
                    NavigationLink {
                        UnfiledRunsView()
                    } label: {
                        LabeledContent("Unfiled", value: "\(runs.filter { $0.site == nil }.count)")
                    }
                } footer: {
                    Text("Visits aren't stored: they're a site's runs grouped by time. Runs more than 4 hours apart start a new visit.")
                }
            }
            .navigationTitle("Sites")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("New site", systemImage: "plus") { naming = true }
                }
            }
            .navigationDestination(for: Site.self) { SiteDetailView(site: $0) }
            .navigationDestination(for: Run.self) { RunDetailView(run: $0) }
            .alert("New site", isPresented: $naming) {
                TextField("Name", text: $newName)
                Button("Cancel", role: .cancel) { newName = "" }
                Button("Create") {
                    let n = newName.trimmingCharacters(in: .whitespaces)
                    if !n.isEmpty { context.insert(Site(name: n)); try? context.save() }
                    newName = ""
                }
            }
        }
    }
}

struct SiteRow: View {
    let site: Site
    @AppStorage(ActiveSite.idKey) private var activeID = ""
    @AppStorage(ActiveSite.lastUseKey) private var lastUse = 0.0

    var body: some View {
        let visits = Visits.group(site.runs, date: \.startedAt)
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
                Text(site.name).font(.body)
                if activeID == site.id.uuidString && ActiveSite.isLive(lastUse: lastUse) {
                    Spacer()
                    Image(systemName: "checkmark").font(.body.weight(.bold)).foregroundStyle(.tint)
                        .accessibilityLabel("Current site")
                }
            }
            Group {
                if let last = visits.first?.first?.startedAt {
                    Text("Last visit \(last.formatted(.relative(presentation: .named))) · \(visits.count) visit\(visits.count == 1 ? "" : "s") · \(site.runs.count) run\(site.runs.count == 1 ? "" : "s")")
                } else {
                    Text("No runs yet")
                }
            }
            .font(.caption).foregroundStyle(.secondary)
        }
    }
}

struct UnfiledRunsView: View {
    @Query(sort: \Run.startedAt, order: .reverse) private var runs: [Run]

    var body: some View {
        List {
            ForEach(runs.filter { $0.site == nil }) { run in
                NavigationLink(value: run) { RunRow(run: run) }
                    .contextMenu { FileMenu(run: run) }
            }
        }
        .navigationTitle("Unfiled")
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct SiteDetailView: View {
    @Bindable var site: Site
    @Environment(\.modelContext) private var context
    @Environment(StoreHost.self) private var store
    @State private var confirmDelete = false
    @State private var eraseError: String?
    @State private var exportJob: ExportJob?
    @AppStorage(ActiveSite.idKey) private var activeID = ""
    @AppStorage(ActiveSite.lastUseKey) private var lastUse = 0.0

    private var workingHere: Bool {
        activeID == site.id.uuidString && Date.now.timeIntervalSince1970 - lastUse < ActiveSite.window
    }

    /// The two most recent Discover runs here on the same subnet, newest first.
    private var discoverPair: (newer: Run, older: Run?)? {
        let d = site.runs.filter { $0.tool == .discovery && $0.status != .failed }.sorted { $0.startedAt > $1.startedAt }
        guard let newest = d.first else { return nil }
        return (newest, d.dropFirst().first { $0.target == newest.target })
    }

    var body: some View {
        List {
            Section {
                if workingHere {
                    Label("Working here: new runs are filed under \(site.name)", systemImage: "mappin.circle.fill")
                        .foregroundStyle(.tint)
                    Button("Stop working here") { ActiveSite.end() }
                } else {
                    Button { ActiveSite.start(site) } label: { Label("Work here", systemImage: "mappin.circle") }
                }
            } footer: {
                Text("While you work here, every run you make is filed under this site. It ends by itself 4 hours after the last run.")
            }
            Section("Notes") {
                TextField("Where the closet is, who has the key…", text: $site.notes, axis: .vertical)
                    .lineLimit(2...6)
            }
            diffSection
            let visits = Visits.group(site.runs, date: \.startedAt)
            Section("Visits") {
                if visits.isEmpty { Text("No runs filed here yet. File a run from History or its detail screen.").foregroundStyle(.secondary) }
                ForEach(Array(visits.enumerated()), id: \.offset) { _, visit in
                    NavigationLink {
                        VisitView(title: Self.visitTitle(visit), runs: visit)
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(Self.visitTitle(visit))
                            Text(Self.toolList(visit)).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            Section {
                Button { exportJob = ExportJob(runs: site.runs, title: site.name) } label: {
                    Label("Export site…", systemImage: "square.and.arrow.up")
                }
                .disabled(site.runs.isEmpty)
            } footer: {
                Text("Every run filed here: JSON, CSV and a SHA-256 manifest, in one zip.")
            }
            Section {
                Button("Delete site…", role: .destructive) { confirmDelete = true }
            }
        }
        .navigationTitle(site.name)
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $exportJob) { ExportSheet(job: $0) }
        .confirmationDialog("Delete \(site.name)?", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete site, keep its runs as Unfiled", role: .destructive) { delete(withRuns: false) }
            if !site.runs.isEmpty {
                Button("Delete site and its \(site.runs.count) runs", role: .destructive) { delete(withRuns: true) }
            }
        } message: {
            Text("The site is erased right away: PacketWise rewrites the history it keeps into a new file and deletes the old one.")
        }
        .alert("Couldn't erase", isPresented: Binding(get: { eraseError != nil }, set: { if !$0 { eraseError = nil } })) {
            Button("OK") {}
        } message: { Text(eraseError ?? "") }
    }

    @ViewBuilder private var diffSection: some View {
        if let pair = discoverPair {
            if let older = pair.older {
                let diff = HostDiff.compare(older: older.hosts.map(HostDiff.Host.init), newer: pair.newer.hosts.map(HostDiff.Host.init))
                Section {
                    ForEach(diff.new, id: \.address) { hostLine($0, tag: "new", color: .green) }
                    ForEach(diff.gone, id: \.address) { hostLine($0, tag: "gone", color: .red) }
                    ForEach(diff.changed, id: \.host.address) { c in
                        let tags = c.addedServices.map { "+ " + (BonjourCatalog.entry(for: $0)?.label ?? $0) }
                            + c.removedServices.map { "− " + (BonjourCatalog.entry(for: $0)?.label ?? $0) }
                            + (c.renamedFrom.map { ["was \($0)"] } ?? [])
                        hostLine(c.host, tag: tags.joined(separator: ", "), color: .yellow)
                    }
                    Text(diff.isEmpty ? "No changes · \(diff.unchanged) hosts" : "\(diff.unchanged) unchanged")
                        .font(.footnote).foregroundStyle(.secondary)
                } header: {
                    Text("New since last visit")
                } footer: {
                    Text("Discover \(pair.newer.target): \(pair.newer.startedAt.formatted(date: .abbreviated, time: .shortened)) vs \(older.startedAt.formatted(date: .abbreviated, time: .shortened)).")
                }
            } else {
                Section("New since last visit") {
                    Text("Run Discover on \(pair.newer.target) here again next visit to see what's new, gone or changed.")
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private func hostLine(_ h: HostDiff.Host, tag: String, color: Color) -> some View {
        HStack {
            Text(h.address).font(.subheadline.monospaced()).frame(minWidth: 110, alignment: .leading)
            Text(h.name ?? "—").font(.subheadline).lineLimit(1)
            Spacer()
            Text(tag).font(.caption.weight(.semibold)).foregroundStyle(color).multilineTextAlignment(.trailing)
        }
    }

    private func delete(withRuns: Bool) {
        if workingHere { ActiveSite.end() }
        if withRuns { site.runs.forEach(context.delete) }
        context.delete(site)
        do {
            try context.save()
            try store.eraseDeleted()      // swaps in the rebuilt store; the screens rebuild with it
        } catch {
            store.noteDeletions()         // erased at next launch instead
            eraseError = error.localizedDescription
        }
    }

    static func visitTitle(_ runs: [Run]) -> String {
        guard let last = runs.first?.startedAt, let first = runs.last?.startedAt else { return "" }
        let day = HistoryTab.dayTitle(Calendar.current.startOfDay(for: first))
        let t1 = first.formatted(date: .omitted, time: .shortened), t2 = last.formatted(date: .omitted, time: .shortened)
        return t1 == t2 ? "\(day) · \(t1)" : "\(day) · \(t1)–\(t2)"
    }

    static func toolList(_ runs: [Run]) -> String {
        var seen: [String] = []
        for r in runs.reversed() where !seen.contains(r.tool.title) { seen.append(r.tool.title) }
        return seen.joined(separator: ", ") + " · \(runs.count) run\(runs.count == 1 ? "" : "s")"
    }
}

struct VisitView: View {
    let title: String
    let runs: [Run]
    @State private var exportJob: ExportJob?

    var body: some View {
        List(runs) { run in NavigationLink(value: run) { RunRow(run: run) } }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Export visit", systemImage: "square.and.arrow.up") { exportJob = ExportJob(runs: runs, title: title) }
                }
            }
            .sheet(item: $exportJob) { ExportSheet(job: $0) }
    }
}
