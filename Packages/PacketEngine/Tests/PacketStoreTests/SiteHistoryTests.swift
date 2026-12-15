import Foundation
import Testing
@testable import PacketStore

@Test func visitsSplitOnFourHourGaps() {
    let base = Date(timeIntervalSince1970: 1_800_000_000)
    let times = [0, 600, 1200, 4 * 3600 + 1201, 30 * 3600].map { base.addingTimeInterval(TimeInterval($0)) }
    let v = Visits.group(times, date: { $0 })
    #expect(v.map(\.count) == [1, 1, 3])                 // newest visit first
    #expect(v[2].first == times[2])                      // newest run first inside a visit
    #expect(Visits.group([Date](), date: { $0 }).isEmpty)
    // Exactly four hours apart stays one visit.
    #expect(Visits.group([base, base.addingTimeInterval(4 * 3600)], date: { $0 }).count == 1)
}

@Test func hostDiffFindsNewGoneAndChanged() {
    typealias H = HostDiff.Host
    let older = [H(address: "10.0.0.2", name: "printer", services: ["_ipp._tcp"]),
                 H(address: "10.0.0.40", name: "RECEPTION-PC", services: []),
                 H(address: "10.0.0.9", name: nil, services: [])]
    let newer = [H(address: "10.0.0.2", name: "printer", services: ["_ipp._tcp", "_ipps._tcp"]),
                 H(address: "10.0.0.77", name: "HP LaserJet", services: []),
                 H(address: "10.0.0.112", name: nil, services: []),
                 H(address: "10.0.0.9", name: nil, services: [])]
    let d = HostDiff.compare(older: older, newer: newer)
    #expect(d.new.map(\.address) == ["10.0.0.77", "10.0.0.112"])   // numeric order
    #expect(d.gone.map(\.address) == ["10.0.0.40"])
    #expect(d.changed.map(\.host.address) == ["10.0.0.2"])
    #expect(d.changed.first?.addedServices == ["_ipps._tcp"])
    #expect(d.unchanged == 1)
    #expect(HostDiff.compare(older: older, newer: older).isEmpty)
}
