import Foundation
import Testing
@testable import PacketCore

// Made with openssl for these tests: a self-signed EC P-256 "switch" and an RSA 2048 CA.
let ecCert = [UInt8](Data(base64Encoded: "MIIC6TCCAo6gAwIBAgIFAaKzxNUwCgYIKoZIzj0EAwIwWjELMAkGA1UEBhMCVVMxGDAWBgNVBAoMD1BhY2tldFdpc2UgVGVzdDETMBEGA1UECwwKRmllbGQgR2VhcjEcMBoGA1UEAwwTc3dpdGNoLmV4YW1wbGUudGVzdDAeFw0yNjEyMTUxNzI2MzZaFw0zNjEyMTIxNzI2MzZaMFoxCzAJBgNVBAYTAlVTMRgwFgYDVQQKDA9QYWNrZXRXaXNlIFRlc3QxEzARBgNVBAsMCkZpZWxkIEdlYXIxHDAaBgNVBAMME3N3aXRjaC5leGFtcGxlLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAT9YoqsGKJ+dOHjjSW7QmV5x2HwQOBFF6OLqmcshVMhoYDq2/M5Es4xLlZCh9EmMVJXg0VovqZQ2+9ixkift0Tzo4IBPzCCATswHQYDVR0OBBYEFAjFZFv47MhOFM/BzuW4peK/ksFMMB8GA1UdIwQYMBaAFAjFZFv47MhOFM/BzuW4peK/ksFMMA8GA1UdEwEB/wQFMAMBAf8wWAYDVR0RBFEwT4ITc3dpdGNoLmV4YW1wbGUudGVzdIIOKi5leGFtcGxlLnRlc3SHBMCoAAKHEP0AAAAAAAAAAAAAAAAAAAGBEG9wc0BleGFtcGxlLnRlc3QwDgYDVR0PAQH/BAQDAgOIMB0GA1UdJQQWMBQGCCsGAQUFBwMBBggrBgEFBQcDAjBfBggrBgEFBQcBAQRTMFEwJAYIKwYBBQUHMAGGGGh0dHA6Ly9vY3NwLmV4YW1wbGUudGVzdDApBggrBgEFBQcwAoYdaHR0cDovL2NhLmV4YW1wbGUudGVzdC9jYS5jcnQwCgYIKoZIzj0EAwIDSQAwRgIhAKQ6LK+jYAfm8z/8Ej/G/SdPQMvkdPVmUcyQOZ0y12gNAiEAleSWK7iEyqsBHz+YY7FBgvVq1sATBPJSZ1OWbwLIHEE=")!)
let rsaCert = [UInt8](Data(base64Encoded: "MIIDPzCCAiegAwIBAgIBBzANBgkqhkiG9w0BAQsFADA3MRMwEQYDVQQDDApPbGQgUm91dGVyMRMwEQYDVQQKDApBY21lLCBJbmMuMQswCQYDVQQGEwJERTAeFw0yNjEyMTUxNzI2MzZaFw0yNzEyMTUxNzI2MzZaMDcxEzARBgNVBAMMCk9sZCBSb3V0ZXIxEzARBgNVBAoMCkFjbWUsIEluYy4xCzAJBgNVBAYTAkRFMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA3JbnWvFUfNwsUX0Kr+/qMbbGo2Rohw1/Vh+9xHYNdBkFLjbnZiCIun7xiW7vny8EOORjyKclxjg51HZgvDo91maE76Z/cnkb4pb5OuGOOEaleQmULH2VRVJmbza320jJqIsUTs/kmtB438tgAwUwSSLgsCvorBoK4mIbN1rSxbvH/xPqJiPyG1JSNub2D/7KAn+eiafgdVesT/tjqd/oWbJvHXFVmerKVMpkAPvxk33tz4HKBfZ0VY56eNUDFyoMsVl3vyxNL2nwhcBXDe9U7CsZGb4yNOBQszPLAIaVobullvCacvDJTT4FB4xZoosxj2vOwSe879psK9NTGYAfGQIDAQABo1YwVDAdBgNVHQ4EFgQUltLl547pJuhb2MVelazVMArgNwAwHwYDVR0jBBgwFoAUltLl547pJuhb2MVelazVMArgNwAwEgYDVR0TAQH/BAgwBgEB/wIBADANBgkqhkiG9w0BAQsFAAOCAQEAU7vkbB55aj7bIat+E0dqyU08fUJQQXywY1AeoMsUCTL9bVPHSaKEdkwEEjZ+GzQwyUSaVn9tj4C7+afaHlTwmjtmDNtrddx5qnMp6+2KeYGukdN3LJsI6PzawEjAr4CHy8xPlieggXLZiueH02Z8RXHl+HYk9IjYkHO8ddQAgWV1UCAxlA+5qaE7om1MGVedprprWA4OvLmiDJCDPz2gnIwzes4XHzjO4WFeIPdIvecV/tZm3xZ/nHO7WFK0A0THqyE7sMNRhsT9bRrAwfnJECL75dqp6bCy2wLyHR+qGiXMHDoHTh2UJNdLJetJGiYvfYx9JBwzJL4lTM+wmDgFkw==")!)

@Test func decodesECCertificate() throws {
    let c = try X509.decode(ecCert)
    #expect(c.version == 3)
    #expect(c.serial == "01:A2:B3:C4:D5")
    #expect(c.signatureAlgorithm == "ecdsa-with-SHA256")
    #expect(c.subject == "C=US, O=PacketWise Test, OU=Field Gear, CN=switch.example.test")
    #expect(c.subjectCommonName == "switch.example.test")
    #expect(c.selfIssued)
    #expect(c.notBefore == 1797355596)
    #expect(c.notAfter == 2112715596)
    #expect(c.publicKey == "EC P-256")
    #expect(c.subjectAltNames == ["DNS:switch.example.test", "DNS:*.example.test", "IP:192.168.0.2", "IP:FD00:0:0:0:0:0:0:1", "email:ops@example.test"])
    #expect(c.keyUsage == ["Digital Signature", "Key Agreement"])
    #expect(c.extendedKeyUsage == ["Server Authentication", "Client Authentication"])
    #expect(c.ocsp == ["http://ocsp.example.test"])
    #expect(c.caIssuers == ["http://ca.example.test/ca.crt"])
    #expect(c.subjectKeyID == "08:C5:64:5B:F8:EC:C8:4E:14:CF:C1:CE:E5:B8:A5:E2:BF:92:C1:4C")
    #expect(c.isCA == true)
}

@Test func decodesRSACertificate() throws {
    let c = try X509.decode(rsaCert)
    #expect(c.serial == "07")
    #expect(c.signatureAlgorithm == "sha256WithRSAEncryption")
    #expect(c.subject == "CN=Old Router, O=Acme, Inc., C=DE")
    #expect(c.publicKey == "RSA 2048")
    #expect(c.isCA == true)
    #expect(c.pathLength == 0)
    #expect(c.notAfter - c.notBefore == 365 * 86_400)
}

@Test func timesDecode() throws {
    #expect(try DER.time(DERNode(tag: DER.Tag.utcTime, value: Array("491231235959Z".utf8)[...])) == 2524607999)
    #expect(try DER.time(DERNode(tag: DER.Tag.utcTime, value: Array("500101000000Z".utf8)[...])) == -631152000)
    #expect(try DER.time(DERNode(tag: DER.Tag.generalizedTime, value: Array("20500101000000Z".utf8)[...])) == 2524608000)
    #expect(throws: DERError.self) { try DER.time(DERNode(tag: DER.Tag.utcTime, value: Array("491331235959Z".utf8)[...])) }
}

@Test func malformedInputIsRefusedNotTrusted() {
    #expect(throws: DERError.self) { try X509.decode([]) }
    #expect(throws: DERError.self) { try X509.decode([0x30, 0x80, 0x00, 0x00]) }           // indefinite length
    #expect(throws: DERError.self) { try X509.decode([0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]) } // runs past the end
    let deep: [UInt8] = Array([[UInt8]](repeating: [0x30, 0x00], count: 200).joined())          // not nested, but junk
    #expect(throws: DERError.self) { try X509.decode(deep) }
    var nested: [UInt8] = []
    for _ in 0..<60 { nested = [0x30, UInt8(nested.count)] + nested }
    #expect(throws: DERError.self) { try X509.decode(Array(nested.suffix(120))) }
}

@Test func certificateDecoderSurvivesFuzzing() {
    var g = SystemRandomNumberGenerator()
    for base in [ecCert, rsaCert] {
        for n in stride(from: 0, to: base.count, by: 7) { _ = try? X509.decode(Array(base.prefix(n))) }
        for _ in 0..<3000 {
            var m = base
            for _ in 0..<Int.random(in: 1...6, using: &g) { m[Int.random(in: 0..<m.count, using: &g)] = UInt8.random(in: 0...255, using: &g) }
            if let c = try? X509.decode(m) { #expect(c.subjectAltNames.count <= 500) }
        }
    }
    for _ in 0..<2000 {
        let junk = (0..<Int.random(in: 0...300, using: &g)).map { _ in UInt8.random(in: 0...255, using: &g) }
        _ = try? X509.decode(junk)
    }
}
