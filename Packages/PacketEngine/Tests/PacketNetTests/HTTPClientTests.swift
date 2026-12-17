import Foundation
import Darwin
import Testing
@testable import PacketNet
import PacketCore

/// A one-shot loopback HTTP server: reads the request, writes `reply`, closes.
private func serveHTTPOnce(_ reply: String) -> UInt16 {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    var one: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
    var sin = sockaddr_in()
    sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    sin.sin_family = sa_family_t(AF_INET)
    sin.sin_addr.s_addr = inet_addr("127.0.0.1")
    _ = withUnsafePointer(to: &sin) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
    listen(fd, 1)
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &sin) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
    let port = UInt16(bigEndian: sin.sin_port)
    Thread {
        let c = accept(fd, nil, nil)
        var buf = [UInt8](repeating: 0, count: 4096)
        _ = recv(c, &buf, buf.count, 0)
        _ = reply.withCString { send(c, $0, strlen($0), 0) }
        usleep(100_000)
        close(c); close(fd)
    }.start()
    return port
}

@Test func targetNormalization() throws {
    #expect(try HTTPTarget.url(from: "example.com").absoluteString == "https://example.com")
    #expect(try HTTPTarget.url(from: " http://192.168.0.1:8080/status ").absoluteString == "http://192.168.0.1:8080/status")
    #expect(throws: HTTPTargetError.scheme("ftp")) { try HTTPTarget.url(from: "ftp://x.org") }
    #expect(throws: HTTPTargetError.credentials) { try HTTPTarget.url(from: "https://admin:pw@10.0.0.1/") }
    #expect(throws: HTTPTargetError.empty) { try HTTPTarget.url(from: "  ") }
}

@Test func plainRequestReadsStatusHeadersAndBody() async throws {
    let port = serveHTTPOnce("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: s=abc\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
    let r = await HTTPClient.run(URL(string: "http://127.0.0.1:\(port)/")!, options: HTTPOptions())
    #expect(r.error == nil)
    #expect(r.status == 200)
    #expect(r.reason == "OK")
    #expect(r.preview == "hello")
    #expect(r.bodySHA256 == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    #expect(r.tls == nil)
    #expect(r.redacted.headers.first { $0.name.lowercased() == "set-cookie" }?.value == "(redacted, 5 characters)")
}

@Test func redirectIsReportedNotFollowedByDefault() async throws {
    let port = serveHTTPOnce("HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    let r = await HTTPClient.run(URL(string: "http://127.0.0.1:\(port)/")!, options: HTTPOptions())
    #expect(r.status == 302)
    #expect(r.redirects.count == 1)
    #expect(r.redirects.first?.location.hasSuffix("/next") == true)
}

@Test func redirectToAnotherHostDropsCredentials() {
    var req = URLRequest(url: URL(string: "https://other.example/next")!)
    req.setValue("Bearer secret", forHTTPHeaderField: "Authorization")
    req.setValue("s=abc", forHTTPHeaderField: "Cookie")
    req.setValue("keep", forHTTPHeaderField: "X-Trace")
    let moved = HTTPExchange.dropSecrets(req, leaving: URL(string: "https://site.example/")!)
    #expect(moved.value(forHTTPHeaderField: "Authorization") == nil)
    #expect(moved.value(forHTTPHeaderField: "Cookie") == nil)
    #expect(moved.value(forHTTPHeaderField: "X-Trace") == "keep")

    let samePlace = HTTPExchange.dropSecrets(req, leaving: URL(string: "https://other.example/start")!)
    #expect(samePlace.value(forHTTPHeaderField: "Authorization") == "Bearer secret")
    let downgraded = HTTPExchange.dropSecrets(URLRequest(url: URL(string: "http://other.example/")!).with(req.allHTTPHeaderFields),
                                              leaving: URL(string: "https://other.example/")!)
    #expect(downgraded.value(forHTTPHeaderField: "Authorization") == nil)
}

private extension URLRequest {
    func with(_ headers: [String: String]?) -> URLRequest {
        var r = self
        for (k, v) in headers ?? [:] { r.setValue(v, forHTTPHeaderField: k) }
        return r
    }
}

@Test func registryFetchRefusesOversizeRepliesAndNonHTTPSRedirects() async throws {
    let big = serveHTTPOnce("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 3000000\r\nConnection: close\r\n\r\n{")
    await #expect(throws: WhoisError.tooLarge) {
        _ = try await HTTPS.get(URL(string: "http://127.0.0.1:\(big)/")!, accept: "application/json", maxBytes: 2_000_000, timeout: 5)
    }
    let moved = serveHTTPOnce("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    await #expect(throws: WhoisError.http(302)) {
        _ = try await HTTPS.get(URL(string: "http://127.0.0.1:\(moved)/")!, accept: "application/json", maxBytes: 2_000_000, timeout: 5)
    }
    let ok = serveHTTPOnce("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
    let (data, _) = try await HTTPS.get(URL(string: "http://127.0.0.1:\(ok)/")!, accept: "application/json", maxBytes: 2_000_000, timeout: 5)
    #expect(data == Data("{}".utf8))
}

@Test func ipv6TargetsBecomeBracketedURLs() throws {
    #expect(try HTTPTarget.url(from: "2001:db8::1").absoluteString == "https://[2001:db8::1]")
    #expect(try HTTPTarget.url(from: "[2001:db8::1]:8443/status").absoluteString == "https://[2001:db8::1]:8443/status")
    #expect(try HTTPTarget.url(from: "http://[::1]:8080/").host == "::1")
    #expect(TLSTarget.parse("[2001:db8::1]:8443").map { "\($0.host) \($0.port)" } == "2001:db8::1 8443")
}

@Test func plainRequestOverIPv6Loopback() async throws {
    let fd = socket(AF_INET6, SOCK_STREAM, 0)
    var one: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
    var a = sockaddr_in6()
    a.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size); a.sin6_family = sa_family_t(AF_INET6); a.sin6_addr = in6addr_loopback
    _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size)) } }
    listen(fd, 1)
    var len = socklen_t(MemoryLayout<sockaddr_in6>.size)
    _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
    let port = UInt16(bigEndian: a.sin6_port)
    Thread {
        let c = accept(fd, nil, nil)
        var buf = [UInt8](repeating: 0, count: 4096)
        _ = recv(c, &buf, buf.count, 0)
        let reply = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        _ = reply.withCString { send(c, $0, strlen($0), 0) }
        usleep(100_000); close(c); close(fd)
    }.start()
    let r = await HTTPClient.run(try HTTPTarget.url(from: "http://[::1]:\(port)/"), options: HTTPOptions())
    #expect(r.error == nil && r.status == 204)
}
