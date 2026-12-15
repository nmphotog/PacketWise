import Foundation
import Darwin
import Testing
@testable import PacketNet
import PacketCore

/// A one-shot loopback server: accepts one connection, optionally reads the request, writes `reply`, closes.
private func serveOnce(_ reply: String, readFirst: Bool) -> (UInt16, Thread) {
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
    let t = Thread {
        let c = accept(fd, nil, nil)
        if readFirst { var buf = [UInt8](repeating: 0, count: 512); _ = recv(c, &buf, buf.count, 0) }
        _ = reply.withCString { send(c, $0, strlen($0), 0) }
        close(c); close(fd)
    }
    t.start()
    return (port, t)
}

@Test func bannerIsReadAndSanitized() {
    let (port, _) = serveOnce("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n\u{1B}[31mjunk\r\n", readFirst: false)
    let o = BannerGrab.exchange(host: "127.0.0.1", port: port, request: [], wait: .seconds(2))
    #expect(o.state == "open")
    #expect(o.banner?.hasPrefix("SSH-2.0-OpenSSH_9.6p1 Ubuntu") == true)
    #expect(o.banner?.contains("\u{1B}") == false)
}

@Test func headRequestGetsHeaders() {
    let (port, _) = serveOnce("HTTP/1.0 200 OK\r\nServer: nginx/1.24.0\r\n\r\n", readFirst: true)
    let req = Array("HEAD / HTTP/1.0\r\nUser-Agent: \(BannerGrab.userAgent)\r\n\r\n".utf8)
    let o = BannerGrab.exchange(host: "127.0.0.1", port: port, request: req, wait: .seconds(2))
    #expect(IdentifyRules.header("server", in: o.banner ?? "") == "nginx/1.24.0")
}

@Test func closedPortIsClosed() {
    let (port, t) = serveOnce("", readFirst: false)   // grab a free port, then let it close
    _ = BannerGrab.exchange(host: "127.0.0.1", port: port, request: [], wait: .seconds(1))
    while !t.isFinished { usleep(1000) }
    #expect(BannerGrab.exchange(host: "127.0.0.1", port: port, request: [], wait: .seconds(1)).state == "closed")
}
