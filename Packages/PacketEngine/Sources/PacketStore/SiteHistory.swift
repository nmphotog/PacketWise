import Foundation

/// Visits aren't stored: they're a site's run times, grouped. Runs more than `gap` apart start a new visit.
public enum Visits {
    public static let gap: TimeInterval = 4 * 3600

    /// Newest visit first; runs inside a visit newest first.
    public static func group<T>(_ items: [T], date: (T) -> Date, gap: TimeInterval = Visits.gap) -> [[T]] {
        let sorted = items.sorted { date($0) > date($1) }
        var visits: [[T]] = []
        for item in sorted {
            if let last = visits.last?.last, date(last).timeIntervalSince(date(item)) <= gap {
                visits[visits.count - 1].append(item)
            } else {
                visits.append([item])
            }
        }
        return visits
    }
}

/// What changed on a subnet between two Discover runs.
public struct HostDiff: Equatable, Sendable {
    public struct Host: Equatable, Sendable {
        public var address: String
        public var name: String?
        public var services: [String]
        public init(address: String, name: String?, services: [String]) {
            self.address = address; self.name = name; self.services = services
        }
    }
    public struct Change: Equatable, Sendable {
        public var host: Host
        public var addedServices: [String]
        public var removedServices: [String]
        public var renamedFrom: String?
    }

    public var new: [Host] = []
    public var gone: [Host] = []
    public var changed: [Change] = []
    public var unchanged = 0

    public var isEmpty: Bool { new.isEmpty && gone.isEmpty && changed.isEmpty }

    public static func compare(older: [Host], newer: [Host]) -> HostDiff {
        let old = Dictionary(older.map { ($0.address, $0) }, uniquingKeysWith: { a, _ in a })
        let now = Dictionary(newer.map { ($0.address, $0) }, uniquingKeysWith: { a, _ in a })
        var d = HostDiff()
        for h in newer.sorted(by: order) {
            guard let was = old[h.address] else { d.new.append(h); continue }
            let added = h.services.filter { !was.services.contains($0) }
            let removed = was.services.filter { !h.services.contains($0) }
            // A name that disappeared is usually a device that didn't answer the name query this time; only a new name counts.
            let renamed = (h.name != nil && was.name != nil && h.name != was.name) ? was.name : nil
            if added.isEmpty && removed.isEmpty && renamed == nil { d.unchanged += 1 }
            else { d.changed.append(.init(host: h, addedServices: added, removedServices: removed, renamedFrom: renamed)) }
        }
        d.gone = older.filter { now[$0.address] == nil }.sorted(by: order)
        return d
    }

    /// Numeric order for IPv4 text, text order otherwise.
    static func order(_ a: Host, _ b: Host) -> Bool {
        let pa = a.address.split(separator: ".").compactMap { Int($0) }
        let pb = b.address.split(separator: ".").compactMap { Int($0) }
        if pa.count == 4 && pb.count == 4 { return pa.lexicographicallyPrecedes(pb) }
        return a.address < b.address
    }
}

public extension HostDiff.Host {
    init(_ o: HostObservation) {
        self.init(address: o.address, name: o.names.first?.name, services: o.services)
    }
}
