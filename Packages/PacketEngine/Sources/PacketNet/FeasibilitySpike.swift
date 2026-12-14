#if DEBUG
import Foundation
import Darwin

// MARK: - Feasibility spike (debug builds only; delete once PROJECT_BRIEF.md has the answers)
//
// Each test reports what iOS actually let us do. Verdicts are observations, not promises.

public struct SpikeResult: Sendable, Identifiable {
    public enum Verdict: String, Sendable { case works = "WORKS", noAnswer = "NO ANSWER", blocked = "BLOCKED", partial = "PARTIAL" }
    public let id = UUID()
    public let name: String
    public let verdict: Verdict
    public let detail: String
}

public enum FeasibilitySpike {

    public static func runAll(gateway: String, outside: String, captureHost: String) async -> [SpikeResult] {
        await Task.detached(priority: .userInitiated) {
            [
                icmpEcho(gateway),
                icmpTTLExceeded(outside),
                udpTTLExceeded(outside),
                udpPortUnreachable(gateway),
                tcpTTLExceeded(outside),
                dontFragment(gateway),
                dscp(captureHost),
            ]
        }.value
    }

    // MARK: 1. ICMP echo and the reply's TTL

    static func icmpEcho(_ host: String) -> SpikeResult {
        let name = "1 ICMP echo + reply TTL → \(host)"
        guard let addr = makeAddr(host, 0) else { return .init(name: name, verdict: .blocked, detail: "bad address") }
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        guard fd >= 0 else { return .init(name: name, verdict: .blocked, detail: "socket(ICMP) failed: \(errText())") }
        defer { close(fd) }
        var on: Int32 = 1
        let recvTTLrc = setsockopt(fd, IPPROTO_IP, IP_RECVTTL, &on, socklen_t(MemoryLayout<Int32>.size))
        let recvTTLnote = recvTTLrc == 0 ? "IP_RECVTTL accepted" : "IP_RECVTTL rejected (\(errText()))"
        let t0 = ContinuousClock.now
        guard sendTo(fd, echoPacket(seq: 1), addr) > 0 else {
            return .init(name: name, verdict: .blocked, detail: "sendto failed: \(errText()); \(recvTTLnote)")
        }
        switch receive(fd, timeoutMs: 2000) {
        case .timeout:
            return .init(name: name, verdict: .noAnswer, detail: "no reply in 2 s; \(recvTTLnote)")
        case .error(let e):
            return .init(name: name, verdict: .blocked, detail: "recv error \(e); \(recvTTLnote)")
        case .data(let r):
            let ms = msSince(t0)
            let ip = parseIPv4(r.bytes)
            let type = ip.icmp.first.map(String.init) ?? "?"
            var parts = ["reply from \(r.from) in \(String(format: "%.1f", ms)) ms, ICMP type \(type)"]
            parts.append(ip.headerTTL.map { "IP header included, TTL \($0)" } ?? "no IP header in payload")
            parts.append(r.cmsgTTL.map { "\(recvTTLnote), cmsg TTL \($0)" } ?? "\(recvTTLnote), no TTL cmsg delivered")
            let gotTTL = ip.headerTTL != nil || r.cmsgTTL != nil
            return .init(name: name, verdict: gotTTL ? .works : .partial, detail: parts.joined(separator: "; "))
        }
    }

    // MARK: 2. ICMP echo with TTL 1 → Time Exceeded (ICMP-mode traceroute)

    static func icmpTTLExceeded(_ host: String) -> SpikeResult {
        let name = "2 ICMP TTL=1 → Time Exceeded (ICMP traceroute) → \(host)"
        guard let addr = makeAddr(host, 0) else { return .init(name: name, verdict: .blocked, detail: "bad address") }
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        guard fd >= 0 else { return .init(name: name, verdict: .blocked, detail: "socket(ICMP) failed: \(errText())") }
        defer { close(fd) }
        var ttl: Int32 = 1
        guard setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            return .init(name: name, verdict: .blocked, detail: "IP_TTL rejected: \(errText())")
        }
        guard sendTo(fd, echoPacket(seq: 2), addr) > 0 else { return .init(name: name, verdict: .blocked, detail: "sendto failed: \(errText())") }
        return describeICMPWait(fd, name: name, want: 11, timeoutMs: 2000)
    }

    // MARK: 3. UDP with TTL 1 → is the Time Exceeded visible anywhere? (UDP-mode traceroute)

    static func udpTTLExceeded(_ host: String) -> SpikeResult {
        let name = "3 UDP TTL=1 → Time Exceeded (UDP traceroute) → \(host):33434"
        guard let addr = makeAddr(host, 33434) else { return .init(name: name, verdict: .blocked, detail: "bad address") }
        let listener = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        defer { if listener >= 0 { close(listener) } }
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return .init(name: name, verdict: .blocked, detail: "socket(UDP) failed: \(errText())") }
        defer { close(fd) }
        var ttl: Int32 = 1
        guard setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            return .init(name: name, verdict: .blocked, detail: "IP_TTL rejected: \(errText())")
        }
        _ = connectTo(fd, addr)
        guard Darwin.send(fd, "PacketWise", 10, 0) > 0 else { return .init(name: name, verdict: .blocked, detail: "send failed: \(errText())") }
        let udpSide: String
        switch receive(fd, timeoutMs: 1500) {
        case .timeout: udpSide = "UDP socket: nothing"
        case .error(let e): udpSide = "UDP socket: error \(e)"
        case .data: udpSide = "UDP socket: unexpected data"
        }
        guard listener >= 0 else { return .init(name: name, verdict: .noAnswer, detail: "\(udpSide); no ICMP listener") }
        let icmp = describeICMPWait(listener, name: name, want: 11, timeoutMs: 500)
        return .init(name: name, verdict: icmp.verdict == .works ? .works : (udpSide.contains("error") ? .partial : .noAnswer),
                     detail: "\(udpSide); ICMP listener: \(icmp.detail)")
    }

    // MARK: 4. UDP to a closed port → ICMP Port Unreachable surfaces as ECONNREFUSED?

    static func udpPortUnreachable(_ host: String) -> SpikeResult {
        let name = "4 UDP closed port → Port Unreachable → \(host):33434"
        guard let addr = makeAddr(host, 33434) else { return .init(name: name, verdict: .blocked, detail: "bad address") }
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return .init(name: name, verdict: .blocked, detail: "socket(UDP) failed: \(errText())") }
        defer { close(fd) }
        _ = connectTo(fd, addr)
        guard Darwin.send(fd, "PacketWise", 10, 0) > 0 else { return .init(name: name, verdict: .blocked, detail: "send failed: \(errText())") }
        switch receive(fd, timeoutMs: 1500) {
        case .error(let e) where e.contains("refused"):
            return .init(name: name, verdict: .works, detail: "recv reported \(e) → closed UDP ports are detectable")
        case .error(let e):
            return .init(name: name, verdict: .partial, detail: "recv error \(e)")
        case .timeout:
            return .init(name: name, verdict: .noAnswer, detail: "nothing in 1.5 s (port open, filtered, or ICMP rate-limited)")
        case .data(let r):
            return .init(name: name, verdict: .partial, detail: "got \(r.bytes.count) bytes back (port is open)")
        }
    }

    // MARK: 5. TCP connect with TTL 1 (TCP-mode traceroute)

    static func tcpTTLExceeded(_ host: String) -> SpikeResult {
        let name = "5 TCP TTL=1 → Time Exceeded (TCP traceroute) → \(host):443"
        guard let addr = makeAddr(host, 443) else { return .init(name: name, verdict: .blocked, detail: "bad address") }
        let listener = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        defer { if listener >= 0 { close(listener) } }
        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return .init(name: name, verdict: .blocked, detail: "socket(TCP) failed: \(errText())") }
        defer { close(fd) }
        var ttl: Int32 = 1
        guard setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            return .init(name: name, verdict: .blocked, detail: "IP_TTL on TCP rejected: \(errText())")
        }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        let rc = connectTo(fd, addr)
        let connectErr = rc == 0 ? "connected immediately" : errText()
        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let ready = poll(&pfd, 1, 2000)
        var soErr: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        _ = getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len)
        let tcpSide = ready > 0 ? "TCP: \(soErr == 0 ? "connected (TTL ignored?)" : String(cString: strerror(soErr)))"
                                : "TCP: no result in 2 s (connect: \(connectErr))"
        guard listener >= 0 else { return .init(name: name, verdict: .noAnswer, detail: "\(tcpSide); no ICMP listener") }
        let icmp = describeICMPWait(listener, name: name, want: 11, timeoutMs: 500)
        let hostUnreach = tcpSide.lowercased().contains("unreachable")
        return .init(name: name, verdict: icmp.verdict == .works ? .works : (hostUnreach ? .partial : .noAnswer),
                     detail: "\(tcpSide); ICMP listener: \(icmp.detail)")
    }

    // MARK: 6. Don't-fragment bit

    static func dontFragment(_ host: String) -> SpikeResult {
        let name = "6 DF bit (MTU testing) → \(host):33434"
        guard let addr = makeAddr(host, 33434) else { return .init(name: name, verdict: .blocked, detail: "bad address") }
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return .init(name: name, verdict: .blocked, detail: "socket(UDP) failed: \(errText())") }
        defer { close(fd) }
        var on: Int32 = 1
        guard setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &on, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            return .init(name: name, verdict: .blocked, detail: "IP_DONTFRAG rejected: \(errText())")
        }
        _ = connectTo(fd, addr)
        let small = [UInt8](repeating: 0x50, count: 1472)   // 1472 + 28 = 1500, fits standard Ethernet MTU
        let big = [UInt8](repeating: 0x50, count: 2000)
        let s1 = small.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, 0) }
        let s1err = s1 < 0 ? errText() : "sent"
        let s2 = big.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, 0) }
        let s2err = s2 < 0 ? errText() : "sent (DF not enforced?)"
        let works = s1 > 0 && s2 < 0
        return .init(name: name, verdict: works ? .works : .partial,
                     detail: "IP_DONTFRAG accepted; 1472-byte payload: \(s1err); 2000-byte payload: \(s2err)")
    }

    // MARK: 7. DSCP marking (verify on the wire with tcpdump on the capture host)

    static func dscp(_ host: String) -> SpikeResult {
        let name = "7 DSCP EF (0xB8) → \(host):9"
        guard let addr = makeAddr(host, 9) else { return .init(name: name, verdict: .blocked, detail: "bad address") }
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return .init(name: name, verdict: .blocked, detail: "socket(UDP) failed: \(errText())") }
        defer { close(fd) }
        var tos: Int32 = 0xB8
        guard setsockopt(fd, IPPROTO_IP, IP_TOS, &tos, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            return .init(name: name, verdict: .blocked, detail: "IP_TOS rejected: \(errText())")
        }
        var back: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        _ = getsockopt(fd, IPPROTO_IP, IP_TOS, &back, &len)
        _ = connectTo(fd, addr)
        var sent = 0
        for _ in 0..<3 where Darwin.send(fd, "PacketWise-DSCP", 15, 0) > 0 { sent += 1 }
        return .init(name: name, verdict: .partial,
                     detail: "IP_TOS accepted, reads back 0x\(String(back, radix: 16)); sent \(sent)/3 datagrams. "
                            + "On-wire check: on \(host) run `sudo tcpdump -ni en0 -v udp port 9` and look for tos 0xb8")
    }

    // MARK: - Helpers

    private enum Received { case timeout, error(String), data(Packet) }
    private struct Packet { var bytes: [UInt8]; var from: String; var cmsgTTL: Int? }

    private static func describeICMPWait(_ fd: Int32, name: String, want: UInt8, timeoutMs: Int32) -> SpikeResult {
        let deadline = ContinuousClock.now + .milliseconds(Int(timeoutMs))
        var seen: [String] = []
        while ContinuousClock.now < deadline {
            let left = Int32(max(1, (deadline - ContinuousClock.now).components.attoseconds / 1_000_000_000_000_000
                                  + (deadline - ContinuousClock.now).components.seconds * 1000))
            switch receive(fd, timeoutMs: left) {
            case .timeout:
                return .init(name: name, verdict: .noAnswer, detail: seen.isEmpty ? "no ICMP received" : "saw only: \(seen.joined(separator: ", "))")
            case .error(let e):
                return .init(name: name, verdict: .blocked, detail: "recv error \(e)")
            case .data(let p):
                let ip = parseIPv4(p.bytes)
                guard let type = ip.icmp.first else { continue }
                if type == want {
                    return .init(name: name, verdict: .works, detail: "ICMP type \(type) from \(p.from)"
                                 + (ip.headerTTL.map { ", reply TTL \($0)" } ?? ""))
                }
                seen.append("type \(type) from \(p.from)")
            }
        }
        return .init(name: name, verdict: .noAnswer, detail: seen.isEmpty ? "no ICMP received" : "saw only: \(seen.joined(separator: ", "))")
    }

    private static func makeAddr(_ ip: String, _ port: UInt16) -> sockaddr_in? {
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = port.bigEndian
        guard inet_pton(AF_INET, ip, &a.sin_addr) == 1 else { return nil }
        return a
    }

    private static func sendTo(_ fd: Int32, _ bytes: [UInt8], _ addr: sockaddr_in) -> Int {
        var a = addr
        return bytes.withUnsafeBytes { buf in
            withUnsafePointer(to: &a) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, buf.baseAddress, buf.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    private static func connectTo(_ fd: Int32, _ addr: sockaddr_in) -> Int32 {
        var a = addr
        return withUnsafePointer(to: &a) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
    }

    private static func receive(_ fd: Int32, timeoutMs: Int32) -> Received {
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&pfd, 1, timeoutMs) > 0 else { return .timeout }
        var buf = [UInt8](repeating: 0, count: 2048)
        var control = [UInt8](repeating: 0, count: 256)
        var from = sockaddr_in()
        var msg = msghdr()
        let n: Int = buf.withUnsafeMutableBytes { b in
            control.withUnsafeMutableBytes { c in
                withUnsafeMutablePointer(to: &from) { f in
                    var iov = iovec(iov_base: b.baseAddress, iov_len: b.count)
                    return withUnsafeMutablePointer(to: &iov) { iovp in
                        msg.msg_name = UnsafeMutableRawPointer(f)
                        msg.msg_namelen = socklen_t(MemoryLayout<sockaddr_in>.size)
                        msg.msg_iov = iovp
                        msg.msg_iovlen = 1
                        msg.msg_control = c.baseAddress
                        msg.msg_controllen = socklen_t(c.count)
                        return recvmsg(fd, &msg, 0)
                    }
                }
            }
        }
        if n < 0 { return .error(errText()) }

        var ttl: Int?
        let hdr = MemoryLayout<cmsghdr>.size
        let clen = Int(msg.msg_controllen)
        var off = 0
        while off + hdr <= clen {
            let (len, level, type) = control.withUnsafeBytes { raw -> (Int, Int32, Int32) in
                let h = raw.loadUnaligned(fromByteOffset: off, as: cmsghdr.self)
                return (Int(h.cmsg_len), h.cmsg_level, h.cmsg_type)
            }
            if len < hdr { break }
            if level == IPPROTO_IP && type == IP_RECVTTL && off + hdr < control.count { ttl = Int(control[off + hdr]) }
            off += (len + 3) & ~3
        }

        var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        var sinAddr = from.sin_addr
        inet_ntop(AF_INET, &sinAddr, &text, socklen_t(text.count))
        let fromText = String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return .data(Packet(bytes: Array(buf.prefix(n)), from: fromText, cmsgTTL: ttl))
    }

    /// Darwin's ICMP datagram sockets may or may not include the IPv4 header; detect it.
    private static func parseIPv4(_ b: [UInt8]) -> (headerTTL: Int?, icmp: ArraySlice<UInt8>) {
        if let first = b.first, first >> 4 == 4 {
            let ihl = Int(first & 0x0F) * 4
            if b.count > ihl && ihl >= 20 { return (Int(b[8]), b[ihl...]) }
        }
        return (nil, b[...])
    }

    private static func echoPacket(seq: UInt16) -> [UInt8] {
        var p: [UInt8] = [8, 0, 0, 0, 0x50, 0x57, UInt8(seq >> 8), UInt8(seq & 0xFF)] + Array("PacketWise spike".utf8)
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < p.count { sum += UInt32(p[i]) << 8 | UInt32(p[i + 1]); i += 2 }
        if i < p.count { sum += UInt32(p[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let ck = ~UInt16(sum)
        p[2] = UInt8(ck >> 8); p[3] = UInt8(ck & 0xFF)
        return p
    }

    private static func msSince(_ t: ContinuousClock.Instant) -> Double {
        let d = ContinuousClock.now - t
        return Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15
    }

    private static func errText() -> String {
        let e = errno
        return "\(String(cString: strerror(e))) (errno \(e))"
    }
}
#endif
