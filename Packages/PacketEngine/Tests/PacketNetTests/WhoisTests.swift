import Foundation
import Testing
@testable import PacketNet
import PacketCore

private let source = RegistrationRecord.Source(protocolName: "RDAP", server: "rdap.test", rttMs: 12)

@Test func rdapDomainParses() throws {
    let json = """
    {"objectClassName":"domain","handle":"123_DOMAIN","ldhName":"EXAMPLE.NET",
     "status":["client transfer prohibited","client delete prohibited"],
     "events":[{"eventAction":"registration","eventDate":"2001-03-14T05:00:00Z"},
               {"eventAction":"expiration","eventDate":"2027-03-14T04:00:00.000Z"},
               {"eventAction":"last changed","eventDate":"2026-02-02T10:11:12Z"}],
     "secureDNS":{"delegationSigned":true},
     "nameservers":[{"ldhName":"NS1.EXAMPLE-DNS.NET"},{"ldhName":"ns2.example-dns.net"}],
     "entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Example Registrar, Inc."]]],
                  "entities":[{"roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","Abuse Desk"],["email",{},"text","abuse@registrar.test"]]]}]},
                 {"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text",""]]]}],
     "remarks":[{"title":"REDACTED FOR PRIVACY","description":["Some data was withheld."]}]}
    """
    let r = try RDAPParse.record(Data(json.utf8), query: .domain("example.net"), source: source)
    #expect(r.name == "example.net")
    #expect(r.registrar == "Example Registrar, Inc.")
    #expect(r.nameservers == ["ns1.example-dns.net", "ns2.example-dns.net"])
    #expect(r.dnssecSigned == true)
    #expect(r.statuses.count == 2)
    #expect(r.expires != nil && r.created != nil && r.updated != nil)
    #expect(r.contacts.contains { $0.role == "Abuse" && $0.email == "abuse@registrar.test" })
    #expect(r.redacted)
    #expect(r.raw.contains("\"ldhName\""))
}

@Test func rdapNetworkAndASNParse() throws {
    let ip = """
    {"objectClassName":"ip network","handle":"NET-203-0-113-0-1","name":"EXAMPLE-NET-1","country":"US",
     "startAddress":"203.0.113.0","endAddress":"203.0.113.255",
     "cidr0_cidrs":[{"v4prefix":"203.0.113.0","length":24}],
     "events":[{"eventAction":"registration","eventDate":"2009-06-22T00:00:00-04:00"}],
     "entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Example Transit LLC"]]],
                  "entities":[{"roles":["abuse","noc"],"vcardArray":["vcard",[["fn",{},"text","NOC"],["email",{},"text","noc@transit.test"]]]}]}]}
    """
    let r = try RDAPParse.record(Data(ip.utf8), query: .ipv4(0xCB00_7109), source: source)
    #expect(r.name == "EXAMPLE-NET-1")
    #expect(r.cidrs == ["203.0.113.0/24"])
    #expect(r.startAddress == "203.0.113.0" && r.endAddress == "203.0.113.255")
    #expect(r.organization == "Example Transit LLC")
    #expect(r.contacts.map(\.role).sorted() == ["Abuse", "Noc", "Registrant"])
    #expect(r.created != nil)

    let asn = #"{"objectClassName":"autnum","handle":"AS64500","startAutnum":64500,"endAutnum":64500,"name":"EXAMPLE-TRANSIT"}"#
    #expect(try RDAPParse.record(Data(asn.utf8), query: .asn(64500), source: source).name == "EXAMPLE-TRANSIT")
    #expect(throws: WhoisError.badReply) { try RDAPParse.record(Data("not json".utf8), query: .asn(1), source: source) }
}

@Test func rdapStripsDisguisedText() throws {
    let json = #"{"ldhName":"evil‮gpj.exe.com","nameservers":[{"ldhName":"ns\u0007.bad.test"}]}"#
    let r = try RDAPParse.record(Data(json.utf8), query: .domain("x.com"), source: source)
    #expect(r.name == "evilgpj.exe.com")
    #expect(r.nameservers == ["ns.bad.test"])
}

@Test func bootstrapFileParses() {
    let json = #"{"version":"1.0","services":[[["com","net"],["https://rdap.verisign.com/com/v1/"]],[["bad"]],[["org"],["https://rdap.org.test/"]]]}"#
    let b = RDAPBootstraps.parse(Data(json.utf8))
    #expect(b?.services.count == 2)
    #expect(b?.server(forDomain: "example.com") == "https://rdap.verisign.com/com/v1/")
    #expect(RDAPBootstraps.parse(Data("{}".utf8)) == nil)
}

/// Live: needs the Mac online. RDAP for a domain and an address (with its origin AS), and classic WHOIS from IANA.
@Test func liveWhoisLookups() async throws {
    let run = UUID()
    let d = try await Whois.lookup(.domain("example.com"), dnsServer: "1.1.1.1", run: run)
    #expect(d.source.protocolName == "RDAP")
    #expect(!d.nameservers.isEmpty)
    // Address registries and Cymru are outside services and sometimes slow: best-effort here.
    if let ip = try? await Whois.lookup(.ipv4(0x0101_0101), dnsServer: "1.1.1.1", run: run), let origin = ip.origin {
        #expect(origin.asn == 13335)
    }
    let (iana, _) = try await WhoisPort43.query("de", server: "whois.iana.org", run: run)
    #expect(WhoisText.referral(iana) != nil)
    _ = await Courier.shared.takeLog(for: run)
}

@Test func port43RefusesReferralsIntoPrivateSpace() {
    #expect(throws: WhoisError.noServer("192.168.1.1")) { _ = try WhoisPort43.exchange(Array("x\r\n".utf8), server: "192.168.1.1", timeout: .seconds(1)) }
    #expect(throws: WhoisError.noServer("127.0.0.1")) { _ = try WhoisPort43.exchange(Array("x\r\n".utf8), server: "127.0.0.1", timeout: .seconds(1)) }
}
