import Foundation
import Darwin
import PacketCore

// MARK: - Report

public struct IdentifyReport: Codable, Sendable, Equatable {
    public struct Port: Codable, Sendable, Equatable {
        public var port: UInt16
        public var service: String?
        public var state: String           // open, closed, filtered
        public var banner: String?         // display-safe, first lines only
    }
    public var target: String
    public var address: String
    public var ttl: Int?
    public var ttlGuess: TTLHint.Guess?
    public var ipid: String?               // pattern label
    public var pingsAnswered: Int
    public var ports: [Port]
    public var reverseDNS: String?
    public var netbios: String?
    public var workgroup: String?
    public var bonjourName: String?
    public var bonjourTypes: [String]
    public var evidence: [Evidence]
    public var verdict: Verdict
}

// MARK: - Banner reading

/// One port's outcome. A final class so a task group passes a single reference (PROJECT_BRIEF working rules).
final class BannerOutcome: Sendable {
    let port: UInt16
    let state: String
    let banner: String?
    init(_ port: UInt16, _ state: String, _ banner: String?) { self.port = port; self.state = state; self.banner = banner }
}

public enum BannerGrab {
    public static let userAgent = "PacketWise/1.0 (Identify)"
    static let maxBytes = 1024

    /// Connect, read what the service says first (up to 1 KB, `wait`), hang up. Plain-HTTP ports get
    /// one `HEAD /` with an honest User-Agent first. Nothing is ever answered back: no logins.
    static func read(host: String, port: UInt16, wait: Duration, run: UUID) async -> BannerOutcome {
        let sendHead = IdentifyPorts.http.contains(port)
        let request = sendHead ? Array("HEAD / HTTP/1.0\r\nHost: \(host)\r\nUser-Agent: \(userAgent)\r\nConnection: close\r\n\r\n".utf8) : []
        let note = sendHead ? "Identify HEAD /" : "Identify banner"
        let r = try? await Courier.shared.send(ActivityEntry(proto: .tcp, destination: host, port: port, bytes: request.count, note: note), run: run) {
            await withCheckedContinuation { (c: CheckedContinuation<BannerOutcome, Never>) in
                DispatchQueue.global(qos: .userInitiated).async {
                    c.resume(returning: exchange(host: host, port: port, request: request, wait: wait))
                }
            }
        }
        return r ?? BannerOutcome(port, "filtered", nil)
    }

    static func exchange(host: String, port: UInt16, request: [UInt8], wait: Duration) -> BannerOutcome {
        guard let addr = IPv4Address.parse(host) else { return BannerOutcome(port, "filtered", nil) }
        let deadline = ContinuousClock.now + wait
        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return BannerOutcome(port, "filtered", nil) }
        defer { close(fd) }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = port.bigEndian
        sin.sin_addr.s_addr = addr.bigEndian
        let rc = withUnsafePointer(to: &sin) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        if rc != 0 && errno != EINPROGRESS { return BannerOutcome(port, errno == ECONNREFUSED ? "closed" : "filtered", nil) }
        guard poll1(fd, POLLOUT, deadline) else { return BannerOutcome(port, "filtered", nil) }
        var soErr: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len)
        if soErr == ECONNREFUSED { return BannerOutcome(port, "closed", nil) }
        guard soErr == 0 else { return BannerOutcome(port, "filtered", nil) }

        if !request.isEmpty {
            _ = request.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        }
        var out = [UInt8]()
        var buf = [UInt8](repeating: 0, count: maxBytes)
        while out.count < maxBytes, poll1(fd, POLLIN, deadline) {
            let n = recv(fd, &buf, maxBytes - out.count, 0)
            if n <= 0 { break }
            out += buf.prefix(n)
        }
        return BannerOutcome(port, "open", clean(out))
    }

    /// Display-safe and short: the first 12 lines, each sanitized; nothing if the service said nothing.
    static func clean(_ bytes: [UInt8]) -> String? {
        guard !bytes.isEmpty else { return nil }
        let text = String(decoding: bytes, as: UTF8.self)
        let lines = text.split(whereSeparator: \.isNewline).prefix(12)
            .map { UntrustedText.display(String($0), maxLength: 200) }
            .filter { !$0.isEmpty }
        return lines.isEmpty ? nil : lines.joined(separator: "\n")
    }

    static func poll1(_ fd: Int32, _ events: Int32, _ deadline: ContinuousClock.Instant) -> Bool {
        var pfd = pollfd(fd: fd, events: Int16(events), revents: 0)
        return poll(&pfd, 1, (deadline - ContinuousClock.now).pollMilliseconds) > 0
    }
}

// MARK: - The run

public enum Identify {
    /// One host, step by step: a short ping run (TTL and IP ID), banners on the chosen ports, names.
    /// `known` carries what Discover already learned (Bonjour), so nothing is asked twice.
    public static func run(address: String, target: String, ports: [UInt16] = IdentifyPorts.standard,
                           knownBonjourName: String? = nil, knownBonjourTypes: [String] = [],
                           wait: Duration = .seconds(2), run: UUID = UUID()) async -> IdentifyReport {
        // 1. Six pings, a quarter second apart: TTL and the IP ID pattern.
        var opts = PingOptions()
        opts.count = 6
        opts.interval = .milliseconds(250)
        opts.timeout = .seconds(1)
        var ttl: Int?
        var ids: [UInt16] = []
        var answered = 0
        do {
            for try await r in ICMPPing.run(host: address, options: opts, run: run) where r.rttMs != nil {
                answered += 1
                ttl = ttl ?? r.ttl
                if let id = r.ipID { ids.append(id) }
            }
        } catch {}   // no ICMP answer is itself a finding: the report says 0 of 6

        // 2. Banners, all ports at once under the Courier's limits.
        var outcomes: [UInt16: BannerOutcome] = [:]
        await withTaskGroup(of: BannerOutcome.self) { group in
            for p in ports { group.addTask { await BannerGrab.read(host: address, port: p, wait: wait, run: run) } }
            for await o in group { outcomes[o.port] = o }
        }
        let portRows = ports.map { p -> IdentifyReport.Port in
            let o = outcomes[p]
            return .init(port: p, service: PortList.service(p), state: o?.state ?? "filtered", banner: o?.banner)
        }

        // 3. Names: reverse DNS and NetBIOS (unicast, one packet each).
        var reverse: String?
        if let v4 = IPv4Address.parse(address) { reverse = await ReverseDNS.name(for: v4) }
        let nb = await NetBIOS.status(of: address, run: run)

        // 4. Evidence and verdict.
        var evidence: [Evidence] = []
        for row in portRows { if let b = row.banner, let e = IdentifyRules.fromBanner(port: row.port, text: b) { evidence.append(e) } }
        evidence += IdentifyRules.fromOpenPorts(Set(portRows.filter { $0.state == "open" }.map(\.port)))
        evidence += IdentifyRules.fromNames(bonjourTypes: knownBonjourTypes, netbios: nb?.computerName)
        let pattern = IPIDPattern.classify(ids)
        if let e = IdentifyRules.fromIPID(pattern) { evidence.append(e) }
        if let e = IdentifyRules.fromTTL(ttl) { evidence.append(e) }
        evidence.sort { $0.weight > $1.weight }

        return IdentifyReport(target: target, address: address, ttl: ttl, ttlGuess: ttl.flatMap(TTLHint.guess),
                              ipid: pattern == .tooFew ? nil : pattern.label, pingsAnswered: answered,
                              ports: portRows, reverseDNS: reverse, netbios: nb?.computerName, workgroup: nb?.workgroup,
                              bonjourName: knownBonjourName, bonjourTypes: knownBonjourTypes,
                              evidence: evidence, verdict: IdentifyRules.verdict(evidence))
    }

    /// A name typed as the target becomes its first IPv4 address.
    public static func resolve(_ target: String) async -> String? {
        if IPv4Address.parse(target) != nil { return target }
        return await withCheckedContinuation { (c: CheckedContinuation<String?, Never>) in
            DispatchQueue.global(qos: .userInitiated).async {
                var hints = addrinfo(ai_flags: 0, ai_family: AF_INET, ai_socktype: SOCK_STREAM, ai_protocol: 0,
                                     ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil)
                var res: UnsafeMutablePointer<addrinfo>?
                guard getaddrinfo(target, nil, &hints, &res) == 0, let first = res else { c.resume(returning: nil); return }
                defer { freeaddrinfo(res) }
                let a = first.pointee.ai_addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
                c.resume(returning: IPv4.string(a))
            }
        }
    }
}
