import Testing
@testable import PacketCore

@Test func ttlGuesses() {
    #expect(TTLHint.guess(64) == .init(initial: 64, hops: 0, short: "Unix-like"))
    #expect(TTLHint.guess(57)?.hops == 7)
    #expect(TTLHint.guess(128)?.short == "Windows")
    #expect(TTLHint.guess(250) == .init(initial: 255, hops: 5, short: "network gear"))
    #expect(TTLHint.guess(0) == nil && TTLHint.guess(300) == nil)
}

@Test func ciscoSwitchIsIdentified() {
    var ev: [Evidence] = []
    ev.append(IdentifyRules.fromBanner(port: 22, text: "SSH-2.0-Cisco-1.25")!)
    ev.append(IdentifyRules.fromBanner(port: 23, text: "\n\nUser Access Verification\n\nUsername:")!)
    ev.append(IdentifyRules.fromIPID(.steady(step: 1))!)
    ev.append(IdentifyRules.fromTTL(255)!)
    let v = IdentifyRules.verdict(ev)
    #expect(v.family == .cisco)
    #expect(v.detail == "IOS")
    #expect(v.confidence == .high)
    #expect(v.label == "Cisco · IOS")
}

@Test func ubuntuServerIsIdentified() {
    let ev = [IdentifyRules.fromBanner(port: 22, text: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")!,
              IdentifyRules.fromTTL(64)!, IdentifyRules.fromIPID(.random)!,
              IdentifyRules.fromBanner(port: 80, text: "HTTP/1.1 301 Moved Permanently\r\nServer: nginx/1.24.0\r\n")!]
    let v = IdentifyRules.verdict(ev)
    #expect(v.label == "Linux · Ubuntu")
    #expect(v.confidence == .high)
    #expect(v.disagreeing == 0)
}

@Test func windowsHostIsIdentified() {
    var ev = [IdentifyRules.fromTTL(128)!, IdentifyRules.fromBanner(port: 80, text: "HTTP/1.1 200 OK\nServer: Microsoft-IIS/10.0")!]
    ev += IdentifyRules.fromOpenPorts([445, 3389])
    let v = IdentifyRules.verdict(ev)
    #expect(v.family == .windows && v.confidence == .high)
}

@Test func disagreementLowersConfidence() {
    // A Windows TTL and an Ubuntu SSH banner (say, a Linux VM behind a Windows host's NAT).
    let ev = [IdentifyRules.fromTTL(128)!, IdentifyRules.fromBanner(port: 22, text: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3")!]
    let v = IdentifyRules.verdict(ev)
    #expect(v.family == .linux)
    #expect(v.disagreeing == 1)
    #expect(v.confidence != .high)
    #expect(IdentifyRules.verdict([]).confidence == .none)
}

@Test func printerAndAppleHints() {
    #expect(IdentifyRules.verdict(IdentifyRules.fromNames(bonjourTypes: ["_ipp._tcp"], netbios: nil) + IdentifyRules.fromOpenPorts([9100])).family == .printer)
    #expect(IdentifyRules.fromOpenPorts([62078]).first?.detail == "iPhone or iPad")
    #expect(IdentifyRules.header("server", in: "HTTP/1.0 200 OK\r\nSERVER:  lighttpd \r\n") == "lighttpd")
    #expect(IdentifyRules.fromBanner(port: 21, text: "220 (vsFTPd 3.0.5)")?.supports == [.linux, .bsd])
    #expect(IdentifyRules.fromBanner(port: 25, text: "nothing to see") == nil)
}

@Test func identifyRulesSurviveHostileText() {
    var rng = SplitMix64(state: 0x5EED_2026_1216)
    let alphabet = Array("SSH-2.0-HTTP/1.1 Server:ciscoubuntu\r\n\u{0}\u{202E}é😀:;")
    for _ in 0..<5_000 {
        let s = String((0..<Int.random(in: 0...300, using: &rng)).map { _ in alphabet[Int.random(in: 0..<alphabet.count, using: &rng)] })
        _ = IdentifyRules.fromBanner(port: UInt16.random(in: 1...65535, using: &rng), text: s)
        _ = IdentifyRules.header("server", in: s)
    }
}

/// A UniFi gateway (Debian) answered with a rising IP ID; that must not count against Linux.
@Test func risingIPIDDoesNotDisagreeWithLinux() {
    let ev = [IdentifyRules.fromBanner(port: 22, text: "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4")!,
              IdentifyRules.fromTTL(64)!, IdentifyRules.fromIPID(.rising(average: 12))!]
    let v = IdentifyRules.verdict(ev)
    #expect(v.family == .linux)
    #expect(v.disagreeing == 0)
}

/// A PlayStation 5 (FreeBSD underneath) with every port closed: TTL 64 and a random IP ID fit Linux,
/// BSD and Apple equally. The verdict must say so, not pick one.
@Test func tiedSignsNameEveryFamilyWithLowConfidence() {
    let v = IdentifyRules.verdict([IdentifyRules.fromTTL(64)!, IdentifyRules.fromIPID(.random)!])
    #expect(v.confidence == .low)
    #expect(v.alternatives.map(Set.init) == [.linux, .bsd, .apple])
    #expect(v.label == "Unix-like (Linux, BSD or Apple)")
}
