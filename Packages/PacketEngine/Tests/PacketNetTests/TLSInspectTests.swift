import Foundation
import Security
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

/// A throwaway self-signed EC identity made with openssl for this test (password "packetwise"); it secures nothing.
private let testP12 = "MIIELAIBAzCCA+IGCSqGSIb3DQEHAaCCA9MEggPPMIIDyzCCAoIGCSqGSIb3DQEHBqCCAnMwggJvAgEAMIICaAYJKoZIhvcNAQcBMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAgsINSU+Mtu7QICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEMFEbPrbKqe24kLNmN9UfbmAggIA7g33BPPAw05hmz/3+IrP462vKBm5EHqpDJVe6zW2R0d/EHY77K39DUsk58t0AyV8lvmk37X9fGRjjn8yCzUcFDrEFM/XbllKFLFLsqUI+KNGA1KrpGyWrmhMd2IVcqHSstKns6k5YvGs5omFL35psBe/lMLSdUNuv//YA799dMTdb/2rMMnI0C0oZGkHPoru/nWd5TJvf+u6+6Ns/UDebXCnR3o4Z3cK5dlOoPnJ1pcUQrEFzrls4pDmBuDx8tB4tvtmwsXjOZ44EVIfH6G3Q196zPXOrHb+anOF4RvuAoGPV4abdCIQd60PKbudNNlE0xqEIhZy5zslKcuuDzUoELowdNaDLqF8mevQNNrplmBUOzkUgxCt5ZiNYPLMsVi+gwKw60zku2U9Pke+sa19EFMSw/VkkeggjRD7Lv7tL4O6uJA+oZYweSw6NztL+zhEYJjWFHMfxPDGJgHbRA5pnaRtr3xf/vlTo4ozabXZvpeq9W+G1t9aiC13N71LppryETwvq4T9u27Ex1BP+OutvwXaVO6Lk5uPwY24zg2FUbmTlET4hAlM6yUX3mTonZZV92nYEs+Xk7mqZPzGRVAj+kNVA4d/EI55m9OXicTjS63cswY4v6jY/HQdzoldV+Oo74hcsFyzB0UQeSJJsyIf6Z6udeycxudw1uR5DY/gO6EwggFBBgkqhkiG9w0BBwGgggEyBIIBLjCCASowggEmBgsqhkiG9w0BDAoBAqCB7zCB7DBXBgkqhkiG9w0BBQ0wSjApBgkqhkiG9w0BBQwwHAQIEn/hG+DnJ4wCAggAMAwGCCqGSIb3DQIJBQAwHQYJYIZIAWUDBAEqBBCYxqLBzvjLKm+jP/TdBmjoBIGQdahG6JTqjiJL4RlFrqrTynLGFrRpgPre0MylFKgRl7GEMEBC+YnaioWTOwTga+SzRREiPlAc0okYo50/bcd0Y1BpA4DOWpdFf96ofKUFRx5DscgOEYkHuIBQEgvmwXE3IUXFqYK1e6j3BwEf6pf9MVxNT0JBp2MRdzP613+848d/IdgSLWsMVL3PaGt1UGvqMSUwIwYJKoZIhvcNAQkVMRYEFCwuL//bqIcsulWqE7xzg8aPKhaMMEEwMTANBglghkgBZQMEAgEFAAQgcEWtUPUnkPN777ej9prdjKlWJ3SN5Gh4QOebT9Nq4BUECKc8ZE62CL5LAgIIAA=="

@Test func pkcs12ImportsInMemoryAndRejectsTheWrongPassword() throws {
    let data = try #require(Data(base64Encoded: testP12))
    let id = try ClientIdentity.importPKCS12(data, password: "packetwise")
    var cert: SecCertificate?
    SecIdentityCopyCertificate(id.identity, &cert)
    #expect(cert.flatMap { SecCertificateCopySubjectSummary($0) as String? } == "PacketWise test client")
    // Memory only: the identity's certificate must not have been added to the keychain.
    let query: [String: Any] = [kSecClass as String: kSecClassCertificate, kSecAttrLabel as String: "PacketWise test client",
                                kSecMatchLimit as String: kSecMatchLimitAll]
    #expect(SecItemCopyMatching(query as CFDictionary, nil) == errSecItemNotFound)
    do {
        _ = try ClientIdentity.importPKCS12(data, password: "nope")
        Issue.record("a wrong password was accepted")
    } catch .wrongPassword {
    } catch {
        Issue.record("expected wrongPassword, got \(error)")
    }
}
