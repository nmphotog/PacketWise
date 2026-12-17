import Testing
@testable import PacketCore

@Test func offsetScaleCentresOnZeroAndKeepsOrder() {
    #expect(OffsetScale.position(0) == 0.5)
    #expect(OffsetScale.position(5) > 0.5 && OffsetScale.position(-5) < 0.5)
    #expect(abs(OffsetScale.position(5) - 0.5 - (0.5 - OffsetScale.position(-5))) < 1e-12)
    #expect(OffsetScale.position(4_800) > OffsetScale.position(14))
    #expect(OffsetScale.position(1_000_000) == 1 && OffsetScale.position(-1_000_000) == 0)
    #expect(abs(OffsetScale.log10(1000) - 3) < 1e-9 && abs(OffsetScale.ln(1) ) < 1e-12)
}

@Test func answerAgreementFindsTheOddOneOut() {
    let a = ["93.184.216.34"], b = ["93.184.215.14"]
    #expect(AnswerAgreement.classify([a, a, a, b]) == [.agree, .agree, .agree, .differs])
    #expect(AnswerAgreement.classify([a, nil, a]) == [.agree, .failed, .agree])
    #expect(AnswerAgreement.classify([a, b]) == [.differs, .differs])          // no majority: can't say who's right
    #expect(AnswerAgreement.classify([["x", "y"], ["y", "x"]]) == [.agree, .agree])   // order doesn't matter
    #expect(AnswerAgreement.classify([a]) == [.agree])
    #expect(AnswerAgreement.classify([[], []]) == [.agree, .agree])           // both empty: same answer
}

@Test func hopLatencyFindsTheLinkThatAddsDelay() {
    let path: [(hop: Int, ms: Double?)] = [(1, 2), (2, 9.8), (3, 11.2), (4, 12), (5, 49.6), (6, 51.3), (7, nil), (8, 52.4)]
    let j = HopLatency.biggestJump(path)
    #expect(j?.from == 4 && j?.to == 5 && j?.persists == true)
    #expect(abs((j?.deltaMs ?? 0) - 37.6) < 1e-9)
    // One router slow to answer, later hops back to normal: not a slow link.
    let blip: [(hop: Int, ms: Double?)] = [(1, 2), (2, 10), (3, 80), (4, 12), (5, 13)]
    #expect(HopLatency.biggestJump(blip)?.to == 3 && HopLatency.biggestJump(blip)?.persists == false)
    #expect(HopLatency.biggestJump([(1, 2), (2, 5)]) == nil)          // under 10 ms
    #expect(HopLatency.median([3, 1, 2]) == 2 && HopLatency.median([1, 2, 3, 4]) == 2.5 && HopLatency.median([]) == nil)
}

@Test func subnetMapBlocksAndCells() {
    let me = IPv4Address.parse("192.168.0.140")!
    let i24 = NetworkInterface(name: "en0", address: me, netmask: 0xFFFF_FF00)
    #expect(SubnetMap.blocks(i24) == [IPv4Address.parse("192.168.0.0")!])
    let i22 = NetworkInterface(name: "en0", address: IPv4Address.parse("10.40.2.87")!, netmask: 0xFFFF_FC00)
    #expect(SubnetMap.blocks(i22).map(IPv4.string) == ["10.40.0.0", "10.40.1.0", "10.40.2.0", "10.40.3.0"])
    let i16 = NetworkInterface(name: "en0", address: IPv4Address.parse("172.16.9.20")!, netmask: 0xFFFF_0000)
    #expect(SubnetMap.blocks(i16).map(IPv4.string) == ["172.16.9.0"])

    let gw = IPv4Address.parse("192.168.0.1")!
    let used: Set<UInt32> = [gw, IPv4Address.parse("192.168.0.2")!, IPv4Address.parse("192.168.0.10")!]
    let p = { (s: String) in SubnetMap.cell(IPv4Address.parse(s)!, in: i24, used: used, gateway: gw) }
    #expect(p("192.168.0.0") == .reserved && p("192.168.0.255") == .reserved)
    #expect(p("192.168.0.1") == .gateway && p("192.168.0.2") == .used && p("192.168.0.3") == .free && p("192.168.0.140") == .me)
    // A /16 scan only covers this device's /24, and .0/.255 there are ordinary, unscanned addresses.
    #expect(SubnetMap.cell(IPv4Address.parse("172.16.9.0")!, in: i16, used: [], gateway: nil) == .outside)

    let run = SubnetMap.longestFreeRun(block: IPv4Address.parse("192.168.0.0")!, in: i24, used: used, gateway: gw)
    #expect(run.map { IPv4.string($0.0) } == "192.168.0.11" && run.map { IPv4.string($0.1) } == "192.168.0.139")   // .3–.9 and .141–.254 are shorter
}

@Test func subnetMapMatchesScanTargetsExactly() {
    for (addr, mask) in [("192.168.0.140", 0xFFFF_FF00), ("10.40.2.87", 0xFFFF_FC00), ("172.16.9.20", 0xFFFF_0000),
                         ("192.168.5.9", 0xFFFF_FFF8), ("10.0.0.1", 0xFFFF_FFFE)] as [(String, UInt32)] {
        let i = NetworkInterface(name: "en0", address: IPv4Address.parse(addr)!, netmask: mask)
        let targets = Set(i.scanTargets)
        for b in SubnetMap.blocks(i) {
            for a in b...(b + 255) {
                let c = SubnetMap.cell(a, in: i, used: [], gateway: nil)
                #expect((c == .free) == targets.contains(a), "\(IPv4.string(a)) in \(addr)")
            }
        }
    }
}
