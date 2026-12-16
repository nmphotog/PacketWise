import SwiftUI
import SwiftData
import PacketCore
import PacketNet
import PacketStore

// MARK: - History, Sites, Run detail, Data & privacy (design canvas "History & Sites")

extension ToolKind {
    var toolID: ToolID? {
        switch self {
        case .discovery: .discover
        case .ping: .ping
        case .trace: .trace
        case .ports: .ports
        case .dns: .dns
        case .whois: .whois
        case .tls: .tls
        case .identify: .identify
        case .http: .http
        case .time: .time
        case .wake: .wake
        case .calculator: .subnet
        case .unknown: nil
        }
    }
    var title: String { toolID?.title ?? "Run" }
    var symbol: String { toolID?.symbol ?? "questionmark.circle" }
}

/// One line describing a run's result, read from its saved output.
/// Whois output is a `RegistrationRecord`, saved with ISO 8601 dates.
func whoisRecord(_ data: Data) -> RegistrationRecord? {
    let d = JSONDecoder()
    d.dateDecodingStrategy = .iso8601
    return try? d.decode(RegistrationRecord.self, from: data)
}

enum RunSummary {
    static func line(_ run: Run) -> String {
        var s = result(run) ?? ""
        switch run.status {
        case .cancelled: s += s.isEmpty ? "Stopped" : " · stopped"
        case .failed: s = "Failed" + (run.errorText.map { ": \($0)" } ?? "")
        case .running: s = "Running"
        case .completed: break
        }
        return s
    }

    private static func result(_ run: Run) -> String? {
        guard let data = run.outputJSON else { return nil }
        let d = JSONDecoder()
        switch run.tool {
        case .discovery:
            guard let o = try? d.decode(Payload.DiscoverOutput.self, from: data) else { return nil }
            let n = o.hosts.count
            return "\(n) host\(n == 1 ? "" : "s")"
        case .ping:
            guard let o = try? d.decode(Payload.PingOutput.self, from: data) else { return nil }
            if let mtu = o.pathMTU { return "path MTU \(mtu)" + (o.mtuVerdict?.contains("black hole") == true ? " · black hole" : "") }
            return "\(o.sent) sent · \(Int(o.lossPercent.rounded()))% loss" + (o.avgMs.map { String(format: " · avg %.1f ms", $0) } ?? "")
        case .trace:
            guard let o = try? d.decode(Payload.TraceOutput.self, from: data) else { return nil }
            let reached = o.hops.last?.probes.contains { $0.kind == "destination" } == true
            let mode = (try? d.decode(Payload.TraceParams.self, from: run.parametersJSON))?.mode ?? ""
            return "\(mode) · \(o.hops.count) hops" + (reached ? "" : " · not reached")
        case .ports:
            guard let o = try? d.decode(Payload.PortsOutput.self, from: data) else { return nil }
            let open = o.rows.filter { $0.outcome == "open" }.count
            let rejected = o.rows.filter { $0.outcome == "rejected" }.count
            return "\(o.rows.count) ports · \(open) open" + (rejected > 0 ? ", \(rejected) rejected" : "")
        case .dns:
            guard let o = try? d.decode(Payload.DNSOutput.self, from: data) else { return nil }
            let type = (try? d.decode(Payload.DNSParams.self, from: run.parametersJSON))?.type ?? ""
            return [type, o.servers.first?.rcode].compactMap { $0 }.joined(separator: " · ")
        case .identify:
            guard let r = try? d.decode(IdentifyReport.self, from: data) else { return nil }
            return r.verdict.confidence == .none ? "no clear answer" : "\(r.verdict.label) · \(r.verdict.confidence.rawValue.lowercased())"
        case .tls:
            guard let r = try? d.decode(TLSReport.self, from: data) else { return nil }
            guard let v = r.version else { return r.chain.isEmpty ? r.error : "handshake failed" }
            var parts = [v, r.trusted ? "trusted" : "not trusted"]
            if let leaf = r.chain.first?.summary {
                let days = Int((TimeInterval(leaf.notAfter) - run.startedAt.timeIntervalSince1970) / 86_400)
                parts.append(days < 0 ? "expired" : "expires in \(days) days")
            }
            return parts.joined(separator: " · ")
        case .http:
            guard let r = try? d.decode(HTTPReport.self, from: data) else { return nil }
            guard let s = r.status else { return r.error }
            return ["\(s) \(r.reason ?? "")", r.timing.map { String(format: "%.0f ms", $0.totalMs) },
                    r.tls?.errorsIgnored == true ? "insecure" : nil].compactMap { $0 }.joined(separator: " · ")
        case .whois:
            guard let r = whoisRecord(data) else { return nil }
            switch r.kind {
            case "Domain":
                guard let e = r.expires else { return r.registrar ?? r.source.protocolName }
                let days = Int(e.timeIntervalSince(run.startedAt) / 86_400)
                return days < 0 ? "expired" : "expires in \(days) days"
            case "AS number": return r.name ?? r.query
            default: return [r.origin.map { "AS\($0.asn)" }, r.registry ?? r.organization].compactMap { $0 }.joined(separator: " · ")
            }
        case .wake:
            guard let o = try? d.decode(Payload.WakeOutput.self, from: data) else { return nil }
            return o.error == nil ? "\(o.sent) magic packet\(o.sent == 1 ? "" : "s") sent" : nil
        case .time:
            guard let r = try? d.decode(TimeReport.self, from: data) else { return nil }
            let worst = r.checks.compactMap(\.offsetMs).max { abs($0) < abs($1) }
            return worst.map { "worst " + TimeResultView.offset($0).replacingOccurrences(of: " this phone", with: "") }
                ?? "no answer"
        default:
            return nil
        }
    }
}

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
                            chip("All", filter == nil) { filter = nil }
                            ForEach(Self.filters, id: \.self) { t in chip(t.title, filter == t) { filter = t } }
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

    private func chip(_ title: String, _ on: Bool, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title).font(.subheadline)
                .padding(.horizontal, 12).frame(minHeight: 34)
                .background(on ? AnyShapeStyle(.tint.opacity(0.25)) : AnyShapeStyle(Color(.tertiarySystemGroupedBackground)), in: Capsule())
                .overlay(Capsule().stroke(on ? AnyShapeStyle(.tint) : AnyShapeStyle(.clear), lineWidth: 1))
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(on ? .isSelected : [])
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

// MARK: - Run detail

struct RunDetailView: View {
    @Bindable var run: Run
    @Query(sort: \Site.name) private var sites: [Site]
    @State private var copied = false
    @State private var exportJob: ExportJob?

    var body: some View {
        let integrity = RunIntegrity.check(run)
        List {
            Section {
                VStack(alignment: .leading, spacing: 4) {
                    Text(run.target).font(.title3.monospaced()).textSelection(.enabled)
                    Text(headline).font(.caption).foregroundStyle(.secondary)
                    Text(RunSummary.line(run)).font(.subheadline)
                }
            }
            RunResultsSection(run: run)
            Section("Filed under") {
                Picker("Site", selection: $run.site) {
                    Text("Unfiled").tag(Site?.none)
                    ForEach(sites) { Text($0.name).tag(Site?.some($0)) }
                }
            }
            Section("Network at the time") {
                if let ip = run.context.ipv4Address {
                    contextRow("Interface", "\(run.context.interfaceName ?? "?") · \(ip)/\(run.context.ipv4PrefixLength ?? 0)")
                }
                contextRow("Gateway", run.context.gateway ?? "—")
                contextRow("DNS", run.context.dnsServers.isEmpty ? "—" : run.context.dnsServers.joined(separator: ", "))
            }
            Section("Notes") {
                TextField("What you saw, what the customer said…", text: $run.notes, axis: .vertical).lineLimit(1...6)
            }
            Section("Activity log") {
                NavigationLink {
                    ActivityLogView(run: run)
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(run.packetsSent.formatted()) packets · \(run.bytesSent.formatted(.byteCount(style: .file))) sent")
                        Text(protocolBreakdown).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            Section {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("SHA-256")
                        switch integrity {
                        case .matches: Label("matches", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
                        case .mismatch: Label("changed since saved", systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        case .unsealed: Text("not recorded").foregroundStyle(.secondary)
                        }
                        Spacer()
                        if let h = run.sha256 {
                            Button(copied ? "Copied" : "Copy") { UIPasteboard.general.string = h; copied = true }
                                .buttonStyle(.borderless)
                        }
                    }
                    .font(.subheadline)
                    if let h = run.sha256 {
                        Text(h).font(.caption2.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }
            } header: {
                Text("Integrity")
            } footer: {
                Text("Taken when the run finished; covers its parameters, results and activity log. Notes and filing aren't covered, so you can change them. A mismatch is shown, never repaired.")
            }
            Section {
                LabeledContent("Device", value: run.deviceName)
                LabeledContent("PacketWise", value: run.appVersion)
            }
            .font(.caption)
        }
        .navigationTitle(run.tool.title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("Export", systemImage: "square.and.arrow.up") {
                    exportJob = ExportJob(runs: [run], title: "\(run.tool.title) \(run.target)")
                }
            }
        }
        .sheet(item: $exportJob) { ExportSheet(job: $0) }
    }

    private func contextRow(_ label: String, _ value: String) -> some View {
        LabeledContent { Text(value).font(.subheadline.monospaced()) } label: { Text(label).font(.subheadline) }
    }

    private var headline: String {
        var s = run.startedAt.formatted(date: .abbreviated, time: .standard)
        if let end = run.endedAt { s += String(format: " · %.1f s", end.timeIntervalSince(run.startedAt)) }
        s += " · " + run.status.rawValue
        return s
    }

    private var protocolBreakdown: String {
        guard let data = run.activityLog, let entries = try? ActivityLogCodec.decode(data) else { return "" }
        let counts = Dictionary(grouping: entries, by: \.proto).mapValues(\.count)
        return counts.sorted { $0.value > $1.value }.map { "\($0.key.rawValue.uppercased()) \($0.value)" }.joined(separator: " · ")
    }
}

struct ActivityLogView: View {
    let run: Run

    var body: some View {
        let entries = (run.activityLog.flatMap { try? ActivityLogCodec.decode($0) }) ?? []
        List {
            Section {
                ForEach(Array(entries.prefix(1000).enumerated()), id: \.offset) { _, e in
                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(e.proto.rawValue.uppercased()) \(e.destination)\(e.port.map { ":\($0)" } ?? "") · \(e.bytes) B")
                            .font(.caption.monospaced())
                        Text([e.time.formatted(.dateTime.hour().minute().second()), e.note].compactMap { $0 }.joined(separator: " · "))
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                }
            } footer: {
                Text(entries.count > 1000 ? "First 1,000 of \(entries.count) entries." : "Everything PacketWise sent for this run.")
            }
        }
        .navigationTitle("Activity log")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// The saved results, per tool.
struct RunResultsSection: View {
    let run: Run

    var body: some View {
        let d = JSONDecoder()
        if let data = run.outputJSON {
            switch run.tool {
            case .discovery:
                if let o = try? d.decode(Payload.DiscoverOutput.self, from: data) {
                    Section("Hosts") {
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
                    }
                }
            case .ping:
                if let o = try? d.decode(Payload.PingOutput.self, from: data) {
                    Section("Replies") {
                        LabeledContent("Min / avg / max", value: [o.minMs, o.avgMs, o.maxMs].map { $0.map { String(format: "%.1f", $0) } ?? "—" }.joined(separator: " / ") + " ms")
                        if let j = o.jitterMs { LabeledContent("Jitter", value: String(format: "%.1f ms", j)) }
                        ForEach(o.replies.prefix(200), id: \.seq) { r in
                            Text("seq \(r.seq)  " + (r.rttMs.map { String(format: "%.1f ms", $0) } ?? (r.problem ?? "no reply"))
                                 + (r.ttl.map { "  ttl \($0)" } ?? ""))
                                .font(.caption.monospaced())
                        }
                    }
                }
            case .trace:
                if let o = try? d.decode(Payload.TraceOutput.self, from: data) {
                    Section("Hops") {
                        ForEach(o.hops, id: \.ttl) { h in
                            let addrs = Array(NSOrderedSet(array: h.probes.compactMap(\.address))) as? [String] ?? []
                            VStack(alignment: .leading, spacing: 1) {
                                Text("\(h.ttl)  " + (addrs.isEmpty ? "* * *" : addrs.joined(separator: ", "))).font(.caption.monospaced())
                                let names = addrs.compactMap { o.names[$0] }
                                Text((names + [h.probes.map { $0.rttMs.map { String(format: "%.0f", $0) } ?? "*" }.joined(separator: " ") + " ms"]).joined(separator: " · "))
                                    .font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            case .ports:
                if let o = try? d.decode(Payload.PortsOutput.self, from: data) {
                    Section("Ports") {
                        ForEach(o.rows, id: \.port) { r in
                            HStack {
                                Text("\(r.port)").font(.subheadline.monospaced()).frame(minWidth: 56, alignment: .leading)
                                Text(r.service ?? "").font(.subheadline).foregroundStyle(.secondary)
                                Spacer()
                                Text(r.outcome).font(.caption.weight(.semibold))
                                    .foregroundStyle(r.outcome == "open" ? .green : (r.outcome == "rejected" ? .yellow : .secondary))
                                if let ms = r.rttMs { Text(String(format: "%.0f ms", ms)).font(.caption.monospaced()).foregroundStyle(.secondary) }
                            }
                        }
                    }
                }
            case .identify:
                if let r = try? d.decode(IdentifyReport.self, from: data) {
                    Section { IdentifyResultView(report: r).listRowInsets(EdgeInsets()).listRowBackground(Color.clear) }
                }
            case .tls:
                if let r = try? d.decode(TLSReport.self, from: data) {
                    Section { TLSResultView(report: r).listRowInsets(EdgeInsets()).listRowBackground(Color.clear) }
                }
            case .http:
                if let r = try? d.decode(HTTPReport.self, from: data) {
                    Section { HTTPResultView(report: r).listRowInsets(EdgeInsets()).listRowBackground(Color.clear) }
                }
            case .whois:
                if let r = whoisRecord(data) {
                    Section { WhoisResultView(record: r).listRowInsets(EdgeInsets()).listRowBackground(Color.clear) }
                }
            case .time:
                if let r = try? d.decode(TimeReport.self, from: data) {
                    Section { TimeResultView(report: r).listRowInsets(EdgeInsets()).listRowBackground(Color.clear) }
                }
            case .dns:
                if let o = try? d.decode(Payload.DNSOutput.self, from: data) {
                    ForEach(o.servers, id: \.server) { s in
                        Section {
                            if let e = s.error { Text(e).font(.caption).foregroundStyle(.orange) }
                            ForEach(Array(s.records.enumerated()), id: \.offset) { _, r in
                                VStack(alignment: .leading, spacing: 1) {
                                    Text("\(r.type)  TTL \(r.ttl)  \(r.name)").font(.caption2.monospaced()).foregroundStyle(.secondary)
                                    Text(r.data).font(.caption.monospaced()).textSelection(.enabled)
                                }
                            }
                        } header: {
                            Text(([s.server, s.rcode] + s.flags.map { Optional($0) }).compactMap { $0 }.joined(separator: " · "))
                        }
                    }
                }
            default:
                EmptyView()
            }
        }
    }
}

// MARK: - Settings › Data & privacy

struct DataPrivacyView: View {
    @Environment(StoreHost.self) private var store
    @Query private var runs: [Run]
    @Query private var sites: [Site]
    @State private var confirmWipe = false
    @State private var wipeError: String?

    private var storeSize: String {
        guard let url = try? StoreLoader.storeURL() else { return "" }
        let bytes = ["", "-wal", "-shm"].reduce(0) { sum, s in
            sum + ((try? FileManager.default.attributesOfItem(atPath: url.path + s)[.size] as? Int) ?? 0)
        }
        return bytes.formatted(.byteCount(style: .file))
    }

    var body: some View {
        Form {
            Section("Stored on this iPhone") {
                LabeledContent("Runs", value: "\(runs.count) · \(storeSize)")
                LabeledContent("Sites", value: "\(sites.count)")
                LabeledContent("Kept for", value: "90 days or the newest 500 runs")
            }
            Section {
                Label("Locked when iPhone is locked", systemImage: "lock.fill")
                Toggle("Include in backups", isOn: Binding(get: { store.includedInBackups }, set: { store.includedInBackups = $0 }))
            } header: {
                Text("Protection")
            } footer: {
                Text("History is encrypted by iOS and can't be read while the phone is locked; that's always on. Include in backups is off unless you turn it on: on, history survives moving to a new phone; off, no network maps go into iCloud or computer backups. Nothing leaves this iPhone unless you export it.")
            }
            Section {
                Button("Wipe all history…", role: .destructive) { confirmWipe = true }
                NavigationLink("How PacketWise erases your data") { ErasePolicyView() }
            }
        }
        .navigationTitle("Data & privacy")
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("Wipe all history?", isPresented: $confirmWipe, titleVisibility: .visible) {
            Button("Wipe all history", role: .destructive) {
                do { try store.wipeAll() } catch { wipeError = error.localizedDescription }
            }
        } message: {
            Text("\(runs.count) runs and \(sites.count) sites will be erased. PacketWise deletes its data file, and iOS destroys that file's encryption key, so it can't be read back from this iPhone. Backups made before now still hold a copy.")
        }
        .alert("Couldn't wipe", isPresented: Binding(get: { wipeError != nil }, set: { if !$0 { wipeError = nil } })) {
            Button("OK") {}
        } message: { Text(wipeError ?? "") }
    }
}

struct ErasePolicyView: View {
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Your history lives in one database file on this iPhone. iOS encrypts it with a key of its own, and while the phone is locked, the file can't be read.")
                Text("**Wipe all history** deletes that file. iOS destroys the file's key with it, so the data can't be read back from this iPhone.")
                Text("**Deleting a site** is erased the same way, right away: PacketWise copies the history you're keeping into a new file and deletes the old one, key and all.")
                Text("**Deleting a run**, and runs removed by the 90-day limit, are erased the same way the next time PacketWise starts.")
                Text("PacketWise doesn't overwrite data to erase it. On flash storage that doesn't work: the storage moves writes around, and the old copy can survive.")
                Text("**What erasing can't reach.** A backup made before you erased. History stays out of backups unless you turn on Include in backups; if you did, older backups keep a copy until they're replaced or deleted. Files you exported and shared are copies outside PacketWise, and erasing history doesn't touch them.")
            }
            .padding(20)
        }
        .navigationTitle("How erasing works")
        .navigationBarTitleDisplayMode(.inline)
    }
}
