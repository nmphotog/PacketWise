import Testing
@testable import PacketCore

@Test func txtTriagePinsMailPolicyAndFoldsTokens() {
    let r = TXTTriage.triage([
        "stripe-verification=AAA",
        "v=spf1 include:_spf.example.net -all",
        "stripe-verification=BBB",
        "google-site-verification=CCC",
        "v=DMARC1; p=reject",
        "some free text with = in it",
        "stripe-verification=DDD",
    ])
    #expect(r.pinned.map(\.kind) == [.spf, .dmarc])
    #expect(r.groups.map(\.key) == ["stripe-verification", "google-site-verification", "Other"])
    #expect(r.groups[0].values == ["stripe-verification=AAA", "stripe-verification=BBB", "stripe-verification=DDD"])
}

@Test func txtTriageKeys() {
    #expect(TXTTriage.key("MS=ms12345") == "MS")
    #expect(TXTTriage.key("no equals sign") == "Other")
    #expect(TXTTriage.key("=leading") == "Other")
    #expect(TXTTriage.key(String(repeating: "k", count: 41) + "=v") == "Other")
    #expect(TXTTriage.pinnedKind("V=SPF1 -all") == .spf)
    #expect(TXTTriage.pinnedKind("v=spf10") == .spf)   // prefix match is good enough for display
    #expect(TXTTriage.triage([]) == TXTTriage.Result())
}

@Test func underscoreHintOnlyWhenTXTIsSPFAlone() {
    #expect(TXTTriage.underscoreHints(name: "example.com.", texts: ["v=spf1 -all"])
            == ["_dmarc.example.com", "_acme-challenge.example.com", "default._domainkey.example.com"])
    #expect(TXTTriage.underscoreHints(name: "example.com", texts: ["v=spf1 -all", "google-site-verification=x"]) == nil)
    #expect(TXTTriage.underscoreHints(name: "example.com", texts: []) == nil)
    #expect(TXTTriage.underscoreHints(name: "_dmarc.example.com", texts: ["v=spf1 -all"]) == nil)
    #expect(TXTTriage.githubChallenge(owner: "nmphotog", name: "packetwise.app") == "_github-pages-challenge-nmphotog.packetwise.app")
    #expect(TXTTriage.githubChallenge(owner: "bad name", name: "x.org") == nil)
    #expect(TXTTriage.githubChallenge(owner: "-x", name: "x.org") == nil)
}
