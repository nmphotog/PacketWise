import Testing
@testable import PacketCore

@Test func whoisQueryRecognizesWhatWasTyped() {
    #expect(WhoisQuery.parse("example.com") == .domain("example.com"))
    #expect(WhoisQuery.parse("  HTTPS://www.Example.com/path?q=1 ") == .domain("www.example.com"))
    #expect(WhoisQuery.parse("example.com.") == .domain("example.com"))
    #expect(WhoisQuery.parse("user@mail.example.org") == .domain("mail.example.org"))
    #expect(WhoisQuery.parse("example.com:8443") == .domain("example.com"))
    #expect(WhoisQuery.parse("192.0.2.10") == .ipv4(0xC000_020A))
    #expect(WhoisQuery.parse("2001:db8::1")?.text == "2001:db8::1")
    #expect(WhoisQuery.parse("[2001:db8::1]:443")?.kindLabel == "IPv6")
    #expect(WhoisQuery.parse("AS64500") == .asn(64500))
    #expect(WhoisQuery.parse("asn 64500") == .asn(64500))
    #expect(WhoisQuery.parse("64500") == .asn(64500))
    #expect(WhoisQuery.parse("4294967296") == nil)         // past 32-bit AS numbers
    #expect(WhoisQuery.parse("localhost") == nil)          // one label
    #expect(WhoisQuery.parse("bad_name.com") == nil)
    #expect(WhoisQuery.parse("-lead.com") == nil)
    #expect(WhoisQuery.parse("café.fr") == nil)            // IDN needs punycode first
    #expect(WhoisQuery.parse("xn--caf-dma.fr") == .domain("xn--caf-dma.fr"))
    #expect(WhoisQuery.parse("") == nil)
}

@Test func bootstrapPicksTheMostSpecificServer() {
    let dns = RDAPBootstrap(services: [
        .init(keys: ["com", "net"], urls: ["http://plain.example/", "https://rdap.example-com.test/com/v1/"]),
        .init(keys: ["uk"], urls: ["https://rdap.uk.test"]),
        .init(keys: ["co.uk"], urls: ["https://rdap.co-uk.test/"]),
        .init(keys: ["insecure"], urls: ["http://only-http.test/"]),
    ])
    #expect(dns.server(forDomain: "www.example.com") == "https://rdap.example-com.test/com/v1/")
    #expect(dns.server(forDomain: "shop.co.uk") == "https://rdap.co-uk.test/")
    #expect(dns.server(forDomain: "gov.uk") == "https://rdap.uk.test/")     // slash added
    #expect(dns.server(forDomain: "example.insecure") == nil)               // HTTPS only
    #expect(dns.server(forDomain: "example.de") == nil)

    let v4 = RDAPBootstrap(services: [
        .init(keys: ["192.0.0.0/8"], urls: ["https://rdap.arin.test/"]),
        .init(keys: ["192.0.2.0/24"], urls: ["https://rdap.ripe.test/"]),
    ])
    #expect(v4.server(forIPv4: 0xC000_020A) == "https://rdap.ripe.test/")
    #expect(v4.server(forIPv4: 0xC0A8_0001) == "https://rdap.arin.test/")
    #expect(v4.server(forIPv4: 0x0A00_0001) == nil)

    let v6 = RDAPBootstrap(services: [.init(keys: ["2001:db8::/32"], urls: ["https://rdap.v6.test/"])])
    #expect(v6.server(forIPv6: IPv6Text.parse("2001:db8:1::5")!) == "https://rdap.v6.test/")
    #expect(v6.server(forIPv6: IPv6Text.parse("2600::1")!) == nil)

    let asn = RDAPBootstrap(services: [.init(keys: ["1-1876", "64500"], urls: ["https://rdap.asn.test/"])])
    #expect(asn.server(forASN: 1000) == "https://rdap.asn.test/")
    #expect(asn.server(forASN: 64500) == "https://rdap.asn.test/")
    #expect(asn.server(forASN: 2000) == nil)

    #expect(RDAPBootstrap.path(for: .domain("example.com")) == "domain/example.com")
    #expect(RDAPBootstrap.path(for: .ipv4(0xC000_020A)) == "ip/192.0.2.10")
    #expect(RDAPBootstrap.path(for: .asn(64500)) == "autnum/64500")
}

@Test func cymruNamesAndReplies() {
    #expect(Cymru.originName(for: .ipv4(0xD85A_6C1F)) == "31.108.90.216.origin.asn.cymru.com")
    #expect(Cymru.originName(for: WhoisQuery.parse("2001:4860:b002::68")!)?.hasSuffix(".2.0.0.b.0.6.8.4.1.0.0.2.origin6.asn.cymru.com") == true)
    #expect(Cymru.originName(for: .domain("example.com")) == nil)
    #expect(Cymru.asName(for: 23028) == "AS23028.asn.cymru.com")

    let o = Cymru.parseOrigin("23028 | 216.90.108.0/24 | US | arin | 1998-09-25")
    #expect(o == Cymru.Origin(asn: 23028, prefix: "216.90.108.0/24", country: "US", registry: "arin", allocated: "1998-09-25"))
    #expect(Cymru.parseOrigin("701 1239 3549 | 216.90.108.0/24 | US | arin | 1998-09-25")?.asn == 701)
    #expect(Cymru.parseOrigin("garbage") == nil)
    #expect(Cymru.parseASName("23028 | US | arin | 2002-01-04 | TEAM-CYMRU - Team Cymru Inc., US") == "TEAM-CYMRU - Team Cymru Inc., US")
}

@Test func whoisTextFieldsAndReferral() {
    let iana = """
    % IANA WHOIS server
    % for more information on IANA, visit http://www.iana.org

    domain:       DE
    organisation: DENIC eG
    whois:        whois.denic.de
    status:       ACTIVE
    """
    #expect(WhoisText.referral(iana) == "whois.denic.de")

    let reply = """
    Domain: example.de
    Nserver: ns1.example.net
    Nserver: ns2.example.net 192.0.2.53
    Status: connect
    Changed: 2025-03-01T10:00:00+01:00
    >>> Last update of WHOIS database <<<
    see https://example.test/terms
    """
    let f = WhoisText.fields(reply)
    #expect(WhoisText.first(f, ["domain"]) == "example.de")
    #expect(WhoisText.all(f, ["nserver"]) == ["ns1.example.net", "ns2.example.net 192.0.2.53"])
    #expect(WhoisText.first(f, ["changed"]) == "2025-03-01T10:00:00+01:00")
    #expect(!f.contains { $0.key.hasPrefix("see https") })
    #expect(WhoisText.referral("whois: evil host; rm -rf") == nil)
}

/// Whois replies, Cymru TXT and typed queries are hostile input too.
@Test func whoisParsersSurviveHostileText() {
    var rng = SplitMix64(state: 0x5EED_2026_1215)
    let alphabet = Array("abcXYZ019 .:|/-_%#>\n\r\t\u{0}\u{202E}\u{200B}é😀[]@?=")
    for _ in 0..<5_000 {
        let s = String((0..<Int.random(in: 0...400, using: &rng)).map { _ in alphabet[Int.random(in: 0..<alphabet.count, using: &rng)] })
        _ = WhoisText.fields(s)
        _ = WhoisText.referral(s)
        _ = Cymru.parseOrigin(s)
        _ = Cymru.parseASName(s)
        if let q = WhoisQuery.parse(s) { _ = q.text; _ = RDAPBootstrap.path(for: q); _ = Cymru.originName(for: q) }
    }
}

@Test func onlyPublicAddressesLeaveThePhone() {
    for a in ["10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1",
              "0.0.0.0", "224.0.0.251", "255.255.255.255", "198.18.0.1", "192.0.0.8"] {
        #expect(!Cymru.isPublic(WhoisQuery.parse(a)!), "\(a)")
    }
    for a in ["1.1.1.1", "8.8.8.8", "172.32.0.1", "100.128.0.1", "47.3.177.100"] {
        #expect(Cymru.isPublic(WhoisQuery.parse(a)!), "\(a)")
    }
    for a in ["::1", "fd00::1", "fe80::1", "ff02::1"] { #expect(!Cymru.isPublic(WhoisQuery.parse(a)!), "\(a)") }
    #expect(Cymru.isPublic(WhoisQuery.parse("2606:4700:4700::1111")!))
    #expect(!Cymru.isPublic(.domain("example.com")))
}

/// "\r\n" is one Character in Swift: WHOIS and HTTP replies use it, and every line splitter must see it.
@Test func crlfRepliesSplitIntoLines() {
    let f = WhoisText.fields("Domain Name: EXAMPLE.DE\r\nRegistrar: Example GmbH\r\nwhois: whois.example.test\r\n")
    #expect(f.count == 3)
    #expect(WhoisText.referral("refer: whois.example.test\r\n") == "whois.example.test")
}
