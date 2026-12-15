import Testing
@testable import PacketCore

@Test func headerTextParsesAndReportsProblems() {
    let p = HTTPHeaderText.parse("Accept: application/json\n\nX-Trace:  abc \nbad line\nHost: evil\nSp ace: x\n")
    #expect(p.headers == [HTTPHeader(name: "Accept", value: "application/json"), HTTPHeader(name: "X-Trace", value: "abc")])
    #expect(p.problems.count == 3)
}

@Test func headerValuesWithControlCharactersAreRefused() {
    #expect(HTTPHeaderText.parse("X-A: one\u{0}two").headers.isEmpty)
    #expect(HTTPHeaderText.parse("X-A: tab\there").headers.count == 1)
}

@Test func secretsAreRedactedForHistory() {
    #expect(HTTPHeader(name: "Authorization", value: "Bearer abc").redacted.value == "(redacted, 10 characters)")
    #expect(HTTPHeader(name: "X-Session-Id", value: "1").isSensitive)
    #expect(HTTPHeader(name: "set-cookie", value: "a=b").isSensitive)
    #expect(HTTPHeader(name: "Server", value: "nginx").redacted.value == "nginx")
}

@Test func bodyTextDetection() {
    #expect(HTTPBody.isText(contentType: "text/html; charset=utf-8", firstBytes: []))
    #expect(HTTPBody.isText(contentType: "application/vnd.api+json", firstBytes: []))
    #expect(!HTTPBody.isText(contentType: "image/png", firstBytes: Array("hello".utf8)))
    #expect(HTTPBody.isText(contentType: nil, firstBytes: Array("plain words".utf8)))
    #expect(!HTTPBody.isText(contentType: nil, firstBytes: [0x89, 0x50, 0x4E, 0x47, 0, 1]))
    // A 512-byte prefix that cuts a 2-byte character in half is still text.
    let cut = Array(String(repeating: "é", count: 300).utf8.prefix(510)) + [0x61, 0xC3]
    #expect(HTTPBody.isText(contentType: nil, firstBytes: cut))
}

@Test func previewIsSanitized() {
    let p = HTTPBody.preview(Array("a\tb\r\n\u{1B}[31mred\u{202E}x".utf8))
    #expect(p == "a    b\n[31mredx")
}

@Test func tlsAndStatusNames() {
    #expect(TLSNames.version(0x0304) == "TLS 1.3")
    #expect(TLSNames.isDeprecated(0x0301))
    #expect(TLSNames.cipher(0x1301) == "TLS_AES_128_GCM_SHA256")
    #expect(TLSNames.cipher(0xC02F) == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
    #expect(TLSNames.cipher(0xABCD) == "0xABCD")
    #expect(HTTPStatus.reason(404) == "Not Found")
    #expect(HTTPStatus.reason(299) == nil)
}

@Test func headerParserSurvivesNoise() {
    var g = SystemRandomNumberGenerator()
    for _ in 0..<500 {
        let bytes = (0..<Int.random(in: 0...200, using: &g)).map { _ in UInt8.random(in: 0...255, using: &g) }
        let p = HTTPHeaderText.parse(String(decoding: bytes, as: UTF8.self))
        #expect(p.headers.count <= 50)
        for h in p.headers { #expect(!h.value.contains("\n") && !h.value.contains("\r")) }
    }
}
