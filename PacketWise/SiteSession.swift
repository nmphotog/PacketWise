import SwiftUI
import SwiftData
import PacketStore

// MARK: - Working at a site (design canvas "Current site · always visible (A + B)")

/// While a site is current, every new run is filed under it. It ends by hand, or by itself 4 hours
/// after the last run filed there (the gap that starts a new visit), so a forgotten session never
/// files the next job under the old site. An ended session is remembered until the user answers the
/// one-time card on Tools ("Work there again" or "Dismiss").
@MainActor
enum ActiveSite {
    static let idKey = "activeSiteID"
    static let lastUseKey = "activeSiteLastUse"
    static let startedKey = "activeSiteStarted"
    static let window: TimeInterval = 4 * 3600

    static func isLive(lastUse: Double, now: Date = .now) -> Bool { now.timeIntervalSince1970 - lastUse < window }

    /// The current site's id; nil when there is none or it has ended by itself.
    static var id: UUID? {
        let d = UserDefaults.standard
        guard let s = d.string(forKey: idKey), let id = UUID(uuidString: s), isLive(lastUse: d.double(forKey: lastUseKey)) else { return nil }
        return id
    }

    static func start(_ site: Site) {
        let d = UserDefaults.standard
        d.set(site.id.uuidString, forKey: idKey)
        d.set(Date.now.timeIntervalSince1970, forKey: startedKey)
        touch()
    }

    /// Clears the session, whether it was live or had ended by itself.
    static func end() {
        for k in [idKey, lastUseKey, startedKey] { UserDefaults.standard.removeObject(forKey: k) }
    }

    static func touch() { UserDefaults.standard.set(Date.now.timeIntervalSince1970, forKey: lastUseKey) }

    /// The current site, if any; the run being filed keeps it alive. An ended session files nothing.
    static func siteForNewRun(_ ctx: ModelContext) -> Site? {
        guard let id else { return nil }
        let d = FetchDescriptor<Site>(predicate: #Predicate { $0.id == id })
        guard let site = try? ctx.fetch(d).first else { end(); return nil }
        touch()
        return site
    }
}

/// The session as views see it, kept current by @AppStorage.
struct SiteSessionState {
    let site: Site?
    let live: Bool
    let started: Date?
    let ended: Date?

    @MainActor
    init(activeID: String, lastUse: Double, started: Double, sites: [Site], now: Date = .now) {
        site = activeID.isEmpty ? nil : sites.first { $0.id.uuidString == activeID }
        live = site != nil && ActiveSite.isLive(lastUse: lastUse, now: now)
        self.started = started > 0 ? Date(timeIntervalSince1970: started) : nil
        ended = site != nil && !live ? Date(timeIntervalSince1970: lastUse + ActiveSite.window) : nil
    }
}

// MARK: - Sites tab: the current site, pinned

struct CurrentSiteCard: View {
    /// Opens the site. A plain button, not a NavigationLink: inside a list row a link draws its own ›.
    let open: (Site) -> Void
    @AppStorage(ActiveSite.idKey) private var activeID = ""
    @AppStorage(ActiveSite.lastUseKey) private var lastUse = 0.0
    @AppStorage(ActiveSite.startedKey) private var started = 0.0
    @Query(sort: \Site.name) private var sites: [Site]

    var body: some View {
        TimelineView(.periodic(from: .now, by: 60)) { tl in
            let s = SiteSessionState(activeID: activeID, lastUse: lastUse, started: started, sites: sites, now: tl.date)
            if let site = s.site, s.live {
                card(site, since: s.started)
            }
        }
    }

    private func card(_ site: Site, since: Date?) -> some View {
        let visit = site.runs.filter { $0.startedAt >= (since ?? .distantPast) }
        var tools: [String] = []
        for r in visit.sorted(by: { $0.startedAt < $1.startedAt }) where !tools.contains(r.tool.title) { tools.append(r.tool.title) }
        let summary = visit.isEmpty ? "No runs yet this visit" : "This visit: \(visit.count) run\(visit.count == 1 ? "" : "s") · " + tools.prefix(4).joined(separator: ", ")
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label("WORKING HERE", systemImage: "circle.fill")
                    .labelStyle(.titleAndIcon).font(.caption.weight(.bold)).foregroundStyle(.tint)
                    .imageScale(.small)
                Spacer()
                if let since { Text("since \(since.formatted(date: .omitted, time: .shortened))").font(.caption).foregroundStyle(.secondary) }
            }
            Text(site.name).font(.title2.weight(.bold))
            Text(summary).font(.footnote).foregroundStyle(.secondary)
            HStack(spacing: 10) {
                Button { open(site) } label: {
                    Text("Open site").frame(maxWidth: .infinity).padding(.vertical, 10)
                        .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
                }
                Button(role: .destructive) { ActiveSite.end() } label: {
                    Text("Stop working here").frame(maxWidth: .infinity).padding(.vertical, 10)
                        .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
                }
            }
            .buttonStyle(.plain)
            .padding(.top, 6)
            Text("New runs are filed here. Ends by itself 4 hours after the last run.").font(.caption).foregroundStyle(.secondary)
        }
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
        .overlay(RoundedRectangle(cornerRadius: 20).stroke(.tint, lineWidth: 1.5))
    }
}

// MARK: - Tool screens: the site chip

/// Under each tool's title while a site is current, so you see where a run will be filed before
/// you start it. No session, no chip: a quick ping never needs one.
struct SiteChip: View {
    @AppStorage(ActiveSite.idKey) private var activeID = ""
    @AppStorage(ActiveSite.lastUseKey) private var lastUse = 0.0
    @AppStorage(ActiveSite.startedKey) private var started = 0.0
    @Query(sort: \Site.name) private var sites: [Site]
    @Environment(\.modelContext) private var context
    @State private var naming = false
    @State private var newName = ""

    var body: some View {
        let s = SiteSessionState(activeID: activeID, lastUse: lastUse, started: started, sites: sites)
        if let current = s.site, s.live {
            Menu {
                Section("Runs are filed under") {
                    ForEach(sites) { site in
                        Button { ActiveSite.start(site) } label: {
                            if site.id == current.id { Label(site.name, systemImage: "checkmark") } else { Text(site.name) }
                        }
                    }
                }
                Button("New site…", systemImage: "plus") { naming = true }
                Button("Stop working here", systemImage: "xmark.circle", role: .destructive) { ActiveSite.end() }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "mappin.and.ellipse")
                    Text(current.name).lineLimit(1)
                    Image(systemName: "chevron.down").font(.caption2.weight(.bold))
                }
                .font(.footnote.weight(.semibold))
                .padding(.horizontal, 12).padding(.vertical, 6)
                .background(.tint.opacity(0.22), in: Capsule())
                .overlay(Capsule().stroke(.tint, lineWidth: 1))
            }
            .accessibilityLabel("Runs are filed under \(current.name)")
            .frame(maxWidth: .infinity)
            .padding(.vertical, 6)
            .background(Color(.systemGroupedBackground))
            .alert("New site", isPresented: $naming) {
                TextField("Name", text: $newName)
                Button("Cancel", role: .cancel) { newName = "" }
                Button("Create and work here") {
                    let n = newName.trimmingCharacters(in: .whitespaces)
                    if !n.isEmpty {
                        let site = Site(name: n)
                        context.insert(site)
                        try? context.save()
                        ActiveSite.start(site)
                    }
                    newName = ""
                }
            }
        }
    }
}

extension View {
    /// The site chip, pinned under the navigation bar of a tool screen.
    func siteChip() -> some View { safeAreaInset(edge: .top, spacing: 0) { SiteChip() } }
}

// MARK: - Tools: live banner, and the one-time card after a session ended by itself

struct ActiveSiteBanner: View {
    @AppStorage(ActiveSite.idKey) private var activeID = ""
    @AppStorage(ActiveSite.lastUseKey) private var lastUse = 0.0
    @AppStorage(ActiveSite.startedKey) private var started = 0.0
    @Query(sort: \Site.name) private var sites: [Site]

    var body: some View {
        TimelineView(.periodic(from: .now, by: 60)) { tl in
            let s = SiteSessionState(activeID: activeID, lastUse: lastUse, started: started, sites: sites, now: tl.date)
            if let site = s.site, s.live {
                HStack(spacing: 10) {
                    Image(systemName: "mappin.and.ellipse").foregroundStyle(.tint)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Working at \(site.name)").font(.subheadline.weight(.semibold))
                        Text("New runs are filed here.").font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("End") { ActiveSite.end() }.font(.subheadline.weight(.semibold))
                }
                .padding(14)
                .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
            } else if let site = s.site, let ended = s.ended {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "mappin.and.ellipse").foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("\(site.name) ended at \(ended.formatted(date: Calendar.current.isDateInToday(ended) ? .omitted : .abbreviated, time: .shortened))")
                            .font(.subheadline.weight(.semibold))
                        Text("No runs for 4 hours, so new runs aren't filed there anymore.").font(.footnote).foregroundStyle(.secondary)
                        HStack(spacing: 18) {
                            Button("Work there again") { ActiveSite.start(site) }
                            Button("Dismiss") { ActiveSite.end() }.foregroundStyle(.secondary)
                        }
                        .font(.subheadline.weight(.semibold))
                        .padding(.top, 4)
                    }
                    Spacer(minLength: 0)
                }
                .padding(14)
                .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
                .overlay(RoundedRectangle(cornerRadius: 20).stroke(Color(.separator), lineWidth: 1))
            }
        }
    }
}
