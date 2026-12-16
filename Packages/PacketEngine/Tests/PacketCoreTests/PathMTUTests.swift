import Testing
@testable import PacketCore

/// Runs the search against a path that carries `mtu`, answering too-big probes the given way.
private func search(mtu: Int, tooBig: PathMTUSearch.Outcome) -> PathMTUSearch {
    var s = PathMTUSearch()
    while let p = s.next { s.record(p, p + PathMTUSearch.headerBytes <= mtu ? .crossed : tooBig) }
    return s
}

@Test func pathMTUFindsFullSizeInOneProbe() {
    let s = search(mtu: 1500, tooBig: .refused)
    #expect(s.mtu == 1500 && s.fullSize && s.probes == 1 && !s.blackHole)
}

@Test func pathMTUFindsTunnelsAndSilentCaps() {
    for mtu in [1280, 1400, 1420, 1476, 900, 576, 29] {
        let loud = search(mtu: mtu, tooBig: .refused)
        #expect(loud.mtu == mtu && !loud.blackHole && loud.probes <= 12)
        let quiet = search(mtu: mtu, tooBig: .vanished)
        #expect(quiet.mtu == mtu && quiet.blackHole && !quiet.fullSize)
    }
}
