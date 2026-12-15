import Foundation
import Testing
@testable import PacketNet
import PacketCore

@Test func tlsTargetsParse() {
    #expect(TLSTarget.parse("example.com")! == ("example.com", 443))
    #expect(TLSTarget.parse("192.168.0.1:8443")! == ("192.168.0.1", 8443))
    #expect(TLSTarget.parse("[fd00::1]:636")! == ("fd00::1", 636))
    #expect(TLSTarget.parse("fd00::1")! == ("fd00::1", 443))
    #expect(TLSTarget.parse("https://host.test:9443/path")! == ("host.test", 9443))
    #expect(TLSTarget.parse("host.test/path")! == ("host.test", 443))
    #expect(TLSTarget.parse("host:0") == nil)
    #expect(TLSTarget.parse("host:99999") == nil)
    #expect(TLSTarget.parse("  ") == nil)
}

/// Live, best effort: the network may be down where tests run. When it answers, the chain must decode.
@Test func liveHandshakeDecodesTheChain() async {
    let r = await TLSInspect.run(host: "www.apple.com", port: 443, timeout: .seconds(8))
    guard r.error == nil else { return }
    #expect(r.version != nil)
    #expect(!r.chain.isEmpty)
    #expect(r.chain.first?.summary != nil)
    #expect(r.chain.first?.pem.hasPrefix("-----BEGIN CERTIFICATE-----") == true)
    #expect(r.chain.first?.summary?.subjectAltNames.contains { $0.hasSuffix("apple.com") } == true)
}
