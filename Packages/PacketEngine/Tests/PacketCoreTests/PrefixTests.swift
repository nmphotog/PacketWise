import Testing
@testable import PacketCore

private func v4(_ s: String) -> IPv4Prefix { IPv4Prefix(s)! }
private func v6(_ s: String) -> IPv6Prefix { IPv6Prefix(s)! }

// MARK: Subnet calculator

@Test func ipv4SubnetDetails() {
    let p = v4("10.1.5.77/22")
    #expect(p.text == "10.1.4.0/22")
    #expect(IPv4.string(p.last) == "10.1.7.255")
    #expect(IPv4.string(p.mask) == "255.255.252.0")
    #expect(IPv4.string(p.wildcard) == "0.0.3.255")
    #expect(p.usableCount == 1022)
    #expect(IPv4.string(p.usableRange.lowerBound) == "10.1.4.1")
    #expect(v4("10.0.0.0/31").usableCount == 2)      // RFC 3021
    #expect(v4("10.0.0.9/32").usableCount == 1)
    #expect(v4("192.168.1.0 255.255.255.0").length == 24)
    #expect(IPv4Prefix("10.0.0.0/33") == nil)
    #expect(IPv4Prefix("10.0.0.0 255.0.255.0") == nil)   // non-contiguous mask
    #expect(IPv4Address.binary(0xC0A8_0101) == "11000000.10101000.00000001.00000001")
}

@Test func ipv6ParseAndFormat() {
    #expect(IPv6Text.compressed(IPv6Text.parse("2001:0db8:0000:0000:0000:ff00:0042:8329")!) == "2001:db8::ff00:42:8329")
    #expect(IPv6Text.compressed(IPv6Text.parse("::1")!) == "::1")
    #expect(IPv6Text.compressed(IPv6Text.parse("::")!) == "::")
    #expect(IPv6Text.compressed(IPv6Text.parse("2001:db8:0:1:0:0:0:1")!) == "2001:db8:0:1::1")   // longest run wins
    #expect(IPv6Text.compressed(IPv6Text.parse("2001:db8:0:0:1:0:0:1")!) == "2001:db8::1:0:0:1")   // leftmost on a tie
    #expect(IPv6Text.compressed(IPv6Text.parse("2001:db8:1:1:1:1:0:1")!) == "2001:db8:1:1:1:1:0:1")  // a single 0 stays
    #expect(IPv6Text.compressed(IPv6Text.parse("::ffff:192.0.2.1")!) == "::ffff:c000:201")
    #expect(IPv6Text.expanded(IPv6Text.parse("2001:db8::1")!) == "2001:0db8:0000:0000:0000:0000:0000:0001")
    #expect(IPv6Text.parse("2001:db8::1::2") == nil)
    #expect(IPv6Text.parse("12345::") == nil)
    #expect(IPv6Text.parse("fe80::1%en0") != nil)
}

@Test func ipv6PrefixDetails() {
    let p = v6("2001:db8:abcd:12::1/48")
    #expect(p.text == "2001:db8:abcd::/48")
    #expect(p.subnetCount(at: 56) == "256")
    #expect(p.subnetCount(at: 64) == "65536")
    #expect(v6("2001:db8::/64").sizeText == "18,446,744,073,709,551,616")
}

// MARK: Summarization

@Test func summarizesContiguousBlock() {
    let s = PrefixMath.summarize(["10.1.4.0/24", "10.1.5.0/24", "10.1.6.0/24", "10.1.7.0/24"].map(v4))!
    #expect(s.covering.text == "10.1.4.0/22")
    #expect(s.aggregates.map(\.text) == ["10.1.4.0/22"])
    #expect(s.extra.isEmpty)
}

@Test func warnsAboutOverCoverage() {
    // Classic trap: .4, .5 and .7 summarized as /22 also swallows .6.
    let s = PrefixMath.summarize(["10.1.4.0/24", "10.1.5.0/24", "10.1.7.0/24"].map(v4))!
    #expect(s.covering.text == "10.1.4.0/22")
    #expect(s.aggregates.map(\.text) == ["10.1.4.0/23", "10.1.7.0/24"])
    #expect(s.extra.map(\.text) == ["10.1.6.0/24"])
}

@Test func summarizeHandlesOverlapAndEdges() {
    let s = PrefixMath.summarize(["192.168.0.0/24", "192.168.0.128/25", "192.168.1.0/24"].map(v4))!
    #expect(s.aggregates.map(\.text) == ["192.168.0.0/23"])
    let all = PrefixMath.summarize(["0.0.0.0/1", "128.0.0.0/1"].map(v4))!
    #expect(all.covering.text == "0.0.0.0/0" && all.extra.isEmpty)
    let top = PrefixMath.summarize(["255.255.255.254/31", "255.255.255.252/31"].map(v4))!
    #expect(top.covering.text == "255.255.255.252/30")
    #expect(top.extra.isEmpty)
}

@Test func blocksFromAwkwardRange() {
    let b = PrefixMath.blocks(from: IPv4Address.parse("10.0.0.3")!, to: IPv4Address.parse("10.0.0.17")!)
    #expect(b.map(\.text) == ["10.0.0.3/32", "10.0.0.4/30", "10.0.0.8/29", "10.0.0.16/31"])
}

@Test func summarizesIPv6() {
    let s = PrefixMath.summarize(["2001:db8:0:0::/64", "2001:db8:0:1::/64", "2001:db8:0:3::/64"].map(v6))!
    #expect(s.covering.text == "2001:db8::/62")
    #expect(s.extra.map(\.text) == ["2001:db8:0:2::/64"])
}

// MARK: VLSM

@Test func vlsmLargestFirstAligned() throws {
    let needs = [PrefixMath.Need(name: "Voice", hosts: 50),
                 PrefixMath.Need(name: "Users", hosts: 100),
                 PrefixMath.Need(name: "P2P", hosts: 2),
                 PrefixMath.Need(name: "Mgmt", hosts: 10)]
    let a = try PrefixMath.vlsm(parent: v4("10.20.0.0/24"), needs: needs)
    #expect(a.map { "\($0.need.name) \($0.prefix.text)" } ==
            ["Users 10.20.0.0/25", "Voice 10.20.0.128/26", "Mgmt 10.20.0.192/28", "P2P 10.20.0.208/30"])
}

@Test func vlsmReportsWhatDoesNotFit() {
    let needs = [PrefixMath.Need(name: "Big", hosts: 200), PrefixMath.Need(name: "Also big", hosts: 100)]
    #expect(throws: PrefixMath.VLSMError.doesNotFit("Also big")) {
        try PrefixMath.vlsm(parent: v4("10.0.0.0/24"), needs: needs)
    }
}

@Test func whereATypedAddressSitsInItsSubnet() {
    let p = IPv4Prefix("192.168.10.75/26")!
    #expect(p.text == "192.168.10.64/26")
    #expect(IPv4Prefix.typedAddress("192.168.10.75/26") == IPv4Address.parse("192.168.10.75"))
    #expect(p.position(of: IPv4Address.parse("192.168.10.75")!) == .host(11, of: 62))
    #expect(p.position(of: IPv4Address.parse("192.168.10.64")!) == .network)
    #expect(p.position(of: IPv4Address.parse("192.168.10.127")!) == .broadcast)
    #expect(p.position(of: IPv4Address.parse("192.168.10.128")!) == nil)
    let p31 = IPv4Prefix("10.0.0.1/31")!
    #expect(p31.position(of: IPv4Address.parse("10.0.0.0")!) == .host(1, of: 2))   // RFC 3021: both are hosts
    // Gemini's sheet: 10.20.4.130/27 → first .129, last .158.
    let q = IPv4Prefix("10.20.4.130/27")!
    #expect(IPv4.string(q.usableRange.lowerBound) == "10.20.4.129" && IPv4.string(q.usableRange.upperBound) == "10.20.4.158")
    #expect(IPv4Prefix("10.0.0.0/29")!.usableCount == 6)
}
