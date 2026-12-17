import Foundation
import Darwin
import PacketCore

// MARK: - Result

/// One registration lookup, as shown on screen and saved with the run. Every string is display-safe
/// (it went through `UntrustedText`) and every list is capped, because all of it comes off the network.
public struct RegistrationRecord: Sendable, Codable, Equatable {
    public struct Contact: Sendable, Codable, Equatable {
        public var role: String
        public var name: String?
        public var email: String?
    }
    public struct Source: Sendable, Codable, Equatable {
        public var protocolName: String        // "RDAP" or "WHOIS"
        public var server: String              // host
        public var rttMs: Double
        public var note: String?               // e.g. "no RDAP for .de"
    }

    public var query: String
    public var kind: String                    // "Domain", "IPv4", "IPv6", "AS number"
    public var name: String?                   // ldhName, network name or AS name
    public var handle: String?
    public var registrar: String?
    public var created: Date?
    public var updated: Date?
    public var expires: Date?
    public var statuses: [String] = []
    public var nameservers: [String] = []
    public var dnssecSigned: Bool?
    public var startAddress: String?
    public var endAddress: String?
    public var cidrs: [String] = []
    public var organization: String?
    public var country: String?
    public var registry: String?
    public var contacts: [Contact] = []
    public var redacted = false
    public var origin: Cymru.Origin?
    public var source: Source
    /// The registry's reply as text (pretty JSON or WHOIS), control characters removed, capped at 64 KB.
    public var raw: String

    public init(query: String, kind: String, source: Source, raw: String) {
        self.query = query; self.kind = kind; self.source = source; self.raw = raw
    }
}

public enum WhoisError: Error, LocalizedError, Equatable {
    case unrecognized
    case noServer(String)
    case notFound
    case http(Int)
    case tooLarge
    case badReply
    case socket(String)
    case timeout

    public var errorDescription: String? {
        switch self {
        case .unrecognized: "Type a domain, an IP address or an AS number."
        case .noServer(let what): "No registry found for \(what)."
        case .notFound: "The registry has no record of that."
        case .http(let code): "The registry answered HTTP \(code)."
        case .tooLarge: "The registry's reply was too large."
        case .badReply: "The registry's reply couldn't be read."
        case .socket(let e): "Connection failed: \(e)"
        case .timeout: "The registry didn't answer in time."
        }
    }
}

// MARK: - RDAP parsing (RFC 9083), tolerant: anything missing stays nil

public enum RDAPParse {
    static let maxItems = 32

    public static func record(_ data: Data, query: WhoisQuery, source: RegistrationRecord.Source) throws -> RegistrationRecord {
        guard let obj = try? JSONSerialization.jsonObject(with: data), let j = obj as? [String: Any] else { throw WhoisError.badReply }
        var r = RegistrationRecord(query: query.text, kind: query.kindLabel, source: source, raw: pretty(data))
        r.handle = text(j["handle"], 64)
        r.country = text(j["country"], 8)
        r.statuses = Array(strings(j["status"]).prefix(maxItems))

        switch query {
        case .domain:
            r.name = text(j["ldhName"], 255)?.lowercased()
            r.nameservers = Array(array(j["nameservers"]).compactMap { text(($0 as? [String: Any])?["ldhName"], 255)?.lowercased() }.prefix(maxItems))
            if let sec = j["secureDNS"] as? [String: Any], let signed = sec["delegationSigned"] as? Bool { r.dnssecSigned = signed }
        case .ipv4, .ipv6:
            r.name = text(j["name"], 128)
            r.startAddress = text(j["startAddress"], 64)
            r.endAddress = text(j["endAddress"], 64)
            r.cidrs = Array(array(j["cidr0_cidrs"]).compactMap { c -> String? in
                guard let c = c as? [String: Any], let len = c["length"] as? Int else { return nil }
                guard let p = text(c["v4prefix"], 64) ?? text(c["v6prefix"], 64) else { return nil }
                return "\(p)/\(len)"
            }.prefix(maxItems))
        case .asn:
            r.name = text(j["name"], 128)
            if let lo = j["startAutnum"] as? Int, let hi = j["endAutnum"] as? Int, lo != hi { r.handle = "AS\(lo)–AS\(hi)" }
        }

        for e in array(j["events"]) {
            guard let e = e as? [String: Any], let action = text(e["eventAction"], 64), let date = text(e["eventDate"], 64).flatMap(parseDate) else { continue }
            switch action.lowercased() {
            case "registration": r.created = r.created ?? date
            case "expiration": r.expires = r.expires ?? date
            case "last changed": r.updated = r.updated ?? date
            default: break
            }
        }

        // Entities: registrar, registrant, abuse, technical, noc… possibly nested (abuse under registrar).
        var seen = 0
        func walk(_ list: [Any], depth: Int) {
            guard depth < 4 else { return }
            for item in list {
                guard seen < maxItems, let ent = item as? [String: Any] else { continue }
                seen += 1
                let roles = strings(ent["roles"])
                let card = vcard(ent["vcardArray"])
                let name = card.fn ?? card.org
                if roles.contains("registrar"), r.registrar == nil { r.registrar = name }
                if roles.contains("registrant") || roles.contains("administrative") {
                    if r.organization == nil { r.organization = card.org ?? card.fn }
                }
                for role in roles where ["abuse", "noc", "technical", "registrant"].contains(role) {
                    if card.fn == nil && card.email == nil { continue }
                    let c = RegistrationRecord.Contact(role: role.capitalized, name: name, email: card.email)
                    if !r.contacts.contains(c) { r.contacts.append(c) }
                }
                walk(array(ent["entities"]), depth: depth + 1)
            }
        }
        walk(array(j["entities"]), depth: 0)
        r.contacts = Array(r.contacts.prefix(8))

        // GDPR-era replies say the data was withheld, in remarks or the RFC 9537 redacted list.
        let remarkText = array(j["remarks"]).compactMap { ($0 as? [String: Any])?["title"] as? String }.joined(separator: " ").lowercased()
        r.redacted = !array(j["redacted"]).isEmpty || remarkText.contains("redact")
        return r
    }

    struct VCard { var fn: String?; var org: String?; var email: String? }

    /// jCard (RFC 7095): `["vcard", [["fn", {}, "text", "Name"], ["email", {}, "text", "x@y"], …]]`.
    static func vcard(_ v: Any?) -> VCard {
        var out = VCard()
        guard let a = v as? [Any], a.count >= 2, let props = a[1] as? [Any] else { return out }
        for p in props.prefix(64) {
            guard let p = p as? [Any], p.count >= 4, let key = p[0] as? String else { continue }
            let value: String? = (p[3] as? String) ?? ((p[3] as? [Any])?.first as? String)
            switch key.lowercased() {
            case "fn": out.fn = out.fn ?? text(value, 128).flatMap { $0.isEmpty ? nil : $0 }
            case "org": out.org = out.org ?? text(value, 128).flatMap { $0.isEmpty ? nil : $0 }
            case "email": out.email = out.email ?? text(value, 128).flatMap { $0.isEmpty ? nil : $0 }
            default: break
            }
        }
        return out
    }

    static func text(_ v: Any?, _ max: Int) -> String? {
        guard let s = v as? String else { return nil }
        return UntrustedText.display(s, maxLength: max)
    }
    static func strings(_ v: Any?) -> [String] { ((v as? [Any]) ?? []).compactMap { text($0, 128) } }
    static func array(_ v: Any?) -> [Any] { Array(((v as? [Any]) ?? []).prefix(256)) }

    static func parseDate(_ s: String) -> Date? {
        let f = ISO8601DateFormatter()
        if let d = f.date(from: s) { return d }
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f.date(from: s) { return d }
        f.formatOptions = [.withFullDate]
        return f.date(from: String(s.prefix(10)))
    }

    static func pretty(_ data: Data) -> String {
        guard let obj = try? JSONSerialization.jsonObject(with: data),
              let p = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]) else { return cleanText(data) }
        return cleanText(p)
    }
}

/// Text from the network, made safe to keep and show: hidden characters stripped line by line, capped.
func cleanText(_ data: Data) -> String {
    let s = String(decoding: data.prefix(WhoisText.maxBytes), as: UTF8.self)
    return s.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
        .prefix(4000)
        .map { UntrustedText.display(String($0), maxLength: 4000) }
        .joined(separator: "\n")
}

// MARK: - Bootstrap files, cached for a week

public actor RDAPBootstraps {
    public static let shared = RDAPBootstraps()
    public enum Registry: String, CaseIterable, Sendable { case dns, ipv4, ipv6, asn }

    private var loaded: [Registry: RDAPBootstrap] = [:]
    private let maxAge: TimeInterval = 7 * 24 * 3600

    public func bootstrap(_ which: Registry, run: UUID) async throws -> RDAPBootstrap {
        if let b = loaded[which] { return b }
        let cache = Self.cacheURL(which)
        let age = (try? cache.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate).map { Date().timeIntervalSince($0) }
        if let age, age < maxAge, let data = try? Data(contentsOf: cache), let b = Self.parse(data) {
            loaded[which] = b
            return b
        }
        do {
            let url = URL(string: "https://data.iana.org/rdap/\(which.rawValue).json")!
            let data = try await Courier.shared.send(ActivityEntry(proto: .http, destination: "data.iana.org", port: 443,
                                                                   note: "RDAP bootstrap \(which.rawValue)"), run: run) {
                try await HTTPS.get(url, accept: "application/json", maxBytes: 2_000_000)
            }.0
            guard let b = Self.parse(data) else { throw WhoisError.badReply }
            try? data.write(to: cache, options: .atomic)
            loaded[which] = b
            return b
        } catch {
            // Offline or IANA unreachable: an old copy is better than nothing.
            if let data = try? Data(contentsOf: cache), let b = Self.parse(data) { loaded[which] = b; return b }
            throw error
        }
    }

    static func cacheURL(_ which: Registry) -> URL {
        let dir = (try? FileManager.default.url(for: .cachesDirectory, in: .userDomainMask, appropriateFor: nil, create: true))
            ?? FileManager.default.temporaryDirectory
        return dir.appendingPathComponent("rdap-bootstrap-\(which.rawValue).json")
    }

    /// `{"services": [[["com","net"], ["https://…/"]], …]}`
    public static func parse(_ data: Data) -> RDAPBootstrap? {
        guard let j = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let services = j["services"] as? [Any] else { return nil }
        let parsed = services.prefix(5000).compactMap { s -> RDAPBootstrap.Service? in
            guard let pair = s as? [Any], pair.count >= 2,
                  let keys = pair[pair.count - 2] as? [String], let urls = pair[pair.count - 1] as? [String] else { return nil }
            return .init(keys: Array(keys.prefix(2000)), urls: Array(urls.prefix(8)))
        }
        return parsed.isEmpty ? nil : RDAPBootstrap(services: parsed)
    }
}

// MARK: - HTTPS and port 43

enum HTTPS {
    /// No cookies, no cache, nothing written to disk.
    static let session = URLSession(configuration: .ephemeral)

    /// GET with the reply capped while it downloads: past `maxBytes` the transfer stops. Redirects are
    /// followed only to https. Returns the body and the time to the answer.
    static func get(_ url: URL, accept: String, maxBytes: Int, timeout: TimeInterval = 15) async throws -> (Data, Double) {
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
        req.httpShouldHandleCookies = false
        req.setValue(accept, forHTTPHeaderField: "Accept")
        let start = ContinuousClock.now
        let (bytes, resp) = try await session.bytes(for: req, delegate: HTTPSOnlyRedirects())
        let ms = (ContinuousClock.now - start).inMilliseconds
        if let http = resp as? HTTPURLResponse, http.statusCode != 200 {
            throw http.statusCode == 404 ? WhoisError.notFound : WhoisError.http(http.statusCode)
        }
        guard resp.expectedContentLength <= Int64(maxBytes) else { throw WhoisError.tooLarge }
        var data = Data()
        for try await b in bytes {
            data.append(b)
            if data.count > maxBytes { throw WhoisError.tooLarge }   // leaving the loop cancels the download
        }
        return (data, ms)
    }
}

/// Registries are reached over https; a redirect anywhere else is refused.
final class HTTPSOnlyRedirects: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest) async -> URLRequest? {
        request.url?.scheme?.lowercased() == "https" ? request : nil
    }
}

public enum WhoisPort43 {
    /// One classic WHOIS query: connect, send the line, read until the server closes (capped at 64 KB).
    public static func query(_ text: String, server: String, timeout: Duration = .seconds(10), run: UUID) async throws -> (String, Double) {
        let line = Array((text + "\r\n").utf8)
        return try await Courier.shared.send(ActivityEntry(proto: .tcp, destination: server, port: 43, bytes: line.count,
                                                           note: "WHOIS \(text)"), run: run) {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<(String, Double), Error>) in
                DispatchQueue.global(qos: .userInitiated).async {
                    c.resume(with: Result { try exchange(line, server: server, timeout: timeout) })
                }
            }
        }
    }

    static func exchange(_ line: [UInt8], server: String, timeout: Duration) throws -> (String, Double) {
        let clock = ContinuousClock()
        let start = clock.now
        let deadline = start + timeout
        var hints = addrinfo(ai_flags: 0, ai_family: AF_UNSPEC, ai_socktype: SOCK_STREAM, ai_protocol: IPPROTO_TCP,
                             ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil)
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(server, "43", &hints, &res) == 0, let first = res else { throw WhoisError.noServer(server) }
        defer { freeaddrinfo(res) }
        // Referrals arrive in plain text; one that points into private or local space is refused.
        guard isPublic(first.pointee.ai_addr, first.pointee.ai_addrlen) else { throw WhoisError.noServer(server) }
        let fd = socket(first.pointee.ai_family, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { throw WhoisError.socket(String(cString: strerror(errno))) }
        defer { close(fd) }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        if connect(fd, first.pointee.ai_addr, first.pointee.ai_addrlen) != 0 && errno != EINPROGRESS {
            throw WhoisError.socket(String(cString: strerror(errno)))
        }
        guard wait(fd, POLLOUT, deadline) else { throw WhoisError.timeout }
        var soErr: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len)
        guard soErr == 0 else { throw WhoisError.socket(String(cString: strerror(soErr))) }
        var sent = 0
        while sent < line.count {
            guard wait(fd, POLLOUT, deadline) else { throw WhoisError.timeout }
            let n = line[sent...].withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
            guard n > 0 else { throw WhoisError.socket(String(cString: strerror(errno))) }
            sent += n
        }
        var out = [UInt8]()
        var buf = [UInt8](repeating: 0, count: 4096)
        var firstByte: Double?
        while out.count < WhoisText.maxBytes {
            guard wait(fd, POLLIN, deadline) else { if out.isEmpty { throw WhoisError.timeout }; break }
            let n = recv(fd, &buf, buf.count, 0)
            if n == 0 { break }
            guard n > 0 else { if errno == EAGAIN { continue }; throw WhoisError.socket(String(cString: strerror(errno))) }
            if firstByte == nil { firstByte = (clock.now - start).inMilliseconds }
            out += buf.prefix(min(n, WhoisText.maxBytes - out.count))
        }
        return (cleanText(Data(out)), firstByte ?? (clock.now - start).inMilliseconds)
    }

    static func wait(_ fd: Int32, _ events: Int32, _ deadline: ContinuousClock.Instant) -> Bool {
        var pfd = pollfd(fd: fd, events: Int16(events), revents: 0)
        return poll(&pfd, 1, (deadline - ContinuousClock.now).pollMilliseconds) > 0
    }

    static func isPublic(_ addr: UnsafeMutablePointer<sockaddr>?, _ len: socklen_t) -> Bool {
        guard let addr else { return false }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(addr, len, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { return false }
        let text = String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return WhoisQuery.parse(text).map(Cymru.isPublic) ?? false
    }
}

// MARK: - The lookup

public enum Whois {
    /// RDAP first. A domain whose TLD has no RDAP server falls back to classic WHOIS (IANA names the
    /// server), and says so. An address also gets its origin AS from Team Cymru over DNS (`dnsServer`).
    /// Runs one step after another, no task group: results here are large values (see PROJECT_BRIEF).
    public static func lookup(_ q: WhoisQuery, dnsServer: String?, run: UUID = UUID()) async throws -> RegistrationRecord {
        var record: RegistrationRecord
        let registry: RDAPBootstraps.Registry = switch q {
        case .domain: .dns
        case .ipv4: .ipv4
        case .ipv6: .ipv6
        case .asn: .asn
        }
        let boot = try await RDAPBootstraps.shared.bootstrap(registry, run: run)
        let base: String? = switch q {
        case .domain(let d): boot.server(forDomain: d)
        case .ipv4(let a): boot.server(forIPv4: a)
        case .ipv6(let a): boot.server(forIPv6: a)
        case .asn(let n): boot.server(forASN: n)
        }

        if let base, let url = URL(string: base + RDAPBootstrap.path(for: q)) {
            let host = url.host ?? base
            let (data, ms) = try await Courier.shared.send(ActivityEntry(proto: .http, destination: host, port: 443,
                                                                         note: "RDAP \(q.text)"), run: run) {
                try await HTTPS.get(url, accept: "application/rdap+json, application/json", maxBytes: 2_000_000)
            }
            record = try RDAPParse.record(data, query: q, source: .init(protocolName: "RDAP", server: host, rttMs: ms))
            record.registry = registryName(host)
        } else if case .domain(let d) = q {
            record = try await port43Domain(d, run: run)
        } else {
            throw WhoisError.noServer(q.text)
        }

        // Origin AS for addresses (one TXT query to Team Cymru).
        if case .domain = q {} else if case .asn = q {} else if let server = dnsServer, let name = Cymru.originName(for: q) {
            if let txt = try? await txtRecord(name, server: server, run: run), var o = Cymru.parseOrigin(txt) {
                if let n = try? await txtRecord(Cymru.asName(for: o.asn), server: server, run: run) { o.asName = Cymru.parseASName(n) }
                record.origin = o
            }
        }
        return record
    }

    static func port43Domain(_ domain: String, run: UUID) async throws -> RegistrationRecord {
        let tld = String(domain.split(separator: ".").last ?? "")
        let (iana, _) = try await WhoisPort43.query(tld, server: "whois.iana.org", run: run)
        guard let server = WhoisText.referral(iana) else { throw WhoisError.noServer(".\(tld)") }
        let (text, ms) = try await WhoisPort43.query(domain, server: server, run: run)
        let f = WhoisText.fields(text)
        var r = RegistrationRecord(query: domain, kind: "Domain",
                                   source: .init(protocolName: "WHOIS", server: server, rttMs: ms, note: "no RDAP for .\(tld)"),
                                   raw: text)
        r.name = WhoisText.first(f, ["domain name", "domain"])?.lowercased()
        r.registrar = WhoisText.first(f, ["registrar", "sponsoring"])
        r.created = WhoisText.first(f, ["creat", "registered", "registration"]).flatMap(RDAPParse.parseDate)
        r.updated = WhoisText.first(f, ["updated", "changed", "modified"]).flatMap(RDAPParse.parseDate)
        r.expires = WhoisText.first(f, ["expir", "paid-till", "renewal"]).flatMap(RDAPParse.parseDate)
        r.statuses = Array(WhoisText.all(f, ["status"]).prefix(16))
        r.nameservers = Array(WhoisText.all(f, ["nserver", "name server", "nameserver"])
            .map { $0.split(separator: " ").first.map(String.init)?.lowercased() ?? $0 }.prefix(16))
        if let d = WhoisText.first(f, ["dnssec"])?.lowercased() { r.dnssecSigned = d.contains("signed") && !d.contains("unsigned") }
        r.registry = server
        r.redacted = text.lowercased().contains("redacted")
        return r
    }

    static func txtRecord(_ name: String, server: String, run: UUID) async throws -> String? {
        let res = try await DNSClient.query(name: name, type: DNSType.txt.rawValue, server: server, timeout: .seconds(5), run: run)
        for rec in res.response.answers { if case .txt(let parts) = rec.data { return parts.joined() } }
        return nil
    }

    /// "rdap.arin.net" → "ARIN"; registries are named after their host.
    static func registryName(_ host: String) -> String {
        let h = host.lowercased()
        for (needle, name) in [("arin", "ARIN"), ("ripe", "RIPE NCC"), ("apnic", "APNIC"), ("lacnic", "LACNIC"), ("afrinic", "AFRINIC")]
            where h.contains(needle) { return name }
        return host
    }
}

// MARK: - Origin AS for Trace hops (opt-in in the app)

/// One Team Cymru lookup per public address; AS names are cached so a path through one carrier asks once.
public actor OriginAS {
    public static let shared = OriginAS()
    private var asNames: [UInt32: String] = [:]

    public func origin(for address: String, dnsServer: String, run: UUID) async -> Cymru.Origin? {
        guard let q = WhoisQuery.parse(address), Cymru.isPublic(q), let name = Cymru.originName(for: q),
              let txt = try? await Whois.txtRecord(name, server: dnsServer, run: run), var o = Cymru.parseOrigin(txt) else { return nil }
        if let n = asNames[o.asn] {
            o.asName = n
        } else if let t = try? await Whois.txtRecord(Cymru.asName(for: o.asn), server: dnsServer, run: run), let n = Cymru.parseASName(t) {
            asNames[o.asn] = n
            o.asName = n
        }
        return o
    }
}
