// Whois (RDAP, classic WHOIS, Team Cymru): the pure parts. No Foundation, no networking.

/// What the user typed, worked out: a domain, an address or an AS number.
public enum WhoisQuery: Sendable, Equatable {
    case domain(String)
    case ipv4(UInt32)
    case ipv6(UInt128)
    case asn(UInt32)

    public var kindLabel: String {
        switch self {
        case .domain: "Domain"
        case .ipv4: "IPv4"
        case .ipv6: "IPv6"
        case .asn: "AS number"
        }
    }

    /// The canonical text sent to the registry.
    public var text: String {
        switch self {
        case .domain(let d): d
        case .ipv4(let a): IPv4.string(a)
        case .ipv6(let a): IPv6Text.compressed(a)
        case .asn(let n): "AS\(n)"
        }
    }

    /// Accepts `example.com`, `https://www.example.com/path`, `example.com.`, `192.0.2.1`,
    /// `2001:db8::1`, `AS64500`, `as64500`, `ASN 64500` and a bare `64500`.
    /// Non-ASCII names (IDN) are not accepted yet: they need punycode first.
    public static func parse(_ raw: String) -> WhoisQuery? {
        var s = raw.trimmingWhitespace().lowercased()
        guard !s.isEmpty, s.count <= 300 else { return nil }

        // AS numbers
        var digits = s
        for p in ["asn", "as"] where digits.hasPrefix(p) { digits = String(digits.dropFirst(p.count)); break }
        digits = digits.trimmingWhitespace()
        if !digits.isEmpty, digits.allSatisfy({ $0.isASCII && $0.isNumber }), digits.count <= 10,
           let n = UInt64(digits), n <= UInt64(UInt32.max) {
            return .asn(UInt32(n))
        }

        // Addresses
        if let v4 = IPv4Address.parse(s) { return .ipv4(v4) }
        if s.contains(":"), let v6 = IPv6Text.parse(s.hasPrefix("[") ? String(s.dropFirst().prefix { $0 != "]" }) : s) {
            return .ipv6(v6)
        }

        // Domains: drop a scheme, a path, a port and a trailing dot.
        if let r = s.firstRange(of: "://") { s = String(s[r.upperBound...]) }
        if let slash = s.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) { s = String(s[..<slash]) }
        if let at = s.lastIndex(of: "@") { s = String(s[s.index(after: at)...]) }
        if let colon = s.lastIndex(of: ":") { s = String(s[..<colon]) }
        if s.hasSuffix(".") { s.removeLast() }
        if let v4 = IPv4Address.parse(s) { return .ipv4(v4) }
        return isDomain(s) ? .domain(s) : nil
    }

    static func isDomain(_ s: String) -> Bool {
        guard s.count <= 253 else { return false }
        let labels = s.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        for l in labels {
            guard (1...63).contains(l.count), l.first != "-", l.last != "-",
                  l.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }) else { return false }
        }
        // The top-level label is letters (or an xn-- punycode label).
        guard let tld = labels.last else { return false }
        return tld.hasPrefix("xn--") || tld.allSatisfy { $0.isLetter }
    }
}

/// IANA's RDAP bootstrap registries (RFC 9224): which server answers for which TLD, range or AS.
public struct RDAPBootstrap: Sendable, Equatable {
    public struct Service: Sendable, Equatable {
        public let keys: [String]
        public let urls: [String]
        public init(keys: [String], urls: [String]) { self.keys = keys; self.urls = urls }
    }
    public let services: [Service]
    public init(services: [Service]) { self.services = services }

    /// HTTPS first; a service listed with plain HTTP only is not used.
    static func pick(_ urls: [String]) -> String? {
        guard var u = urls.first(where: { $0.lowercased().hasPrefix("https://") }) else { return nil }
        if !u.hasSuffix("/") { u += "/" }
        return u
    }

    /// Longest matching label suffix: a key `co.uk` beats `uk`.
    public func server(forDomain domain: String) -> String? {
        var best: (len: Int, url: String)?
        for s in services {
            for k in s.keys {
                let k = k.lowercased()
                guard domain == k || domain.hasSuffix("." + k), let u = Self.pick(s.urls) else { continue }
                if k.count > (best?.len ?? -1) { best = (k.count, u) }
            }
        }
        return best?.url
    }

    public func server(forIPv4 a: UInt32) -> String? {
        var best: (len: Int, url: String)?
        for s in services {
            for k in s.keys {
                guard let (net, len) = Self.v4Prefix(k), len <= 32 else { continue }
                let mask: UInt32 = len == 0 ? 0 : ~UInt32(0) << UInt32(32 - len)
                guard a & mask == net & mask, let u = Self.pick(s.urls) else { continue }
                if len > (best?.len ?? -1) { best = (len, u) }
            }
        }
        return best?.url
    }

    public func server(forIPv6 a: UInt128) -> String? {
        var best: (len: Int, url: String)?
        for s in services {
            for k in s.keys {
                let parts = k.split(separator: "/")
                guard parts.count == 2, let net = IPv6Text.parse(String(parts[0])), let len = Int(parts[1]), (0...128).contains(len) else { continue }
                let mask: UInt128 = len == 0 ? 0 : ~UInt128(0) << UInt128(128 - len)
                guard a & mask == net & mask, let u = Self.pick(s.urls) else { continue }
                if len > (best?.len ?? -1) { best = (len, u) }
            }
        }
        return best?.url
    }

    /// Keys are `"1-1876"` ranges or single numbers.
    public func server(forASN n: UInt32) -> String? {
        for s in services {
            for k in s.keys {
                let parts = k.split(separator: "-")
                guard let lo = UInt32(parts.first ?? ""), let hi = UInt32(parts.last ?? "") else { continue }
                if (lo...max(lo, hi)).contains(n), let u = Self.pick(s.urls) { return u }
            }
        }
        return nil
    }

    static func v4Prefix(_ k: String) -> (UInt32, Int)? {
        let parts = k.split(separator: "/")
        guard parts.count == 2, let len = Int(parts[1]) else { return nil }
        // Bootstrap keys can be short ("1.0.0.0/8" is the norm, but pad "41/8" style just in case).
        var octets = parts[0].split(separator: ".").map(String.init)
        while octets.count < 4 { octets.append("0") }
        guard let net = IPv4Address.parse(octets.joined(separator: ".")) else { return nil }
        return (net, len)
    }

    /// The RDAP path for a query, relative to a server's base URL.
    public static func path(for q: WhoisQuery) -> String {
        switch q {
        case .domain(let d): "domain/" + d
        case .ipv4, .ipv6: "ip/" + q.text
        case .asn(let n): "autnum/\(n)"
        }
    }
}

/// Team Cymru's IP-to-ASN service over DNS (one TXT record, pipe-separated).
public enum Cymru {
    public struct Origin: Sendable, Equatable, Codable {
        public var asn: UInt32
        public var prefix: String
        public var country: String
        public var registry: String
        public var allocated: String
        public var asName: String?
        public init(asn: UInt32, prefix: String, country: String, registry: String, allocated: String, asName: String? = nil) {
            self.asn = asn; self.prefix = prefix; self.country = country; self.registry = registry
            self.allocated = allocated; self.asName = asName
        }
    }

    /// `4.3.2.1.origin.asn.cymru.com` or the nibble form under `origin6.asn.cymru.com`.
    public static func originName(for q: WhoisQuery) -> String? {
        guard let rev = DNSCodec.reverseName(for: q.text) else { return nil }
        if rev.hasSuffix(".in-addr.arpa") { return String(rev.dropLast(".in-addr.arpa".count)) + ".origin.asn.cymru.com" }
        if rev.hasSuffix(".ip6.arpa") { return String(rev.dropLast(".ip6.arpa".count)) + ".origin6.asn.cymru.com" }
        return nil
    }

    public static func asName(for asn: UInt32) -> String { "AS\(asn).asn.cymru.com" }

    /// Only globally routed addresses are worth asking about, and only those may leave the phone:
    /// private, CGNAT, loopback, link-local, multicast and reserved space stay local.
    public static func isPublic(_ q: WhoisQuery) -> Bool {
        switch q {
        case .ipv4(let a):
            let blocked: [(UInt32, Int)] = [(0x0000_0000, 8), (0x0A00_0000, 8), (0x6440_0000, 10), (0x7F00_0000, 8),
                                            (0xA9FE_0000, 16), (0xAC10_0000, 12), (0xC000_0000, 24), (0xC0A8_0000, 16),
                                            (0xC612_0000, 15), (0xE000_0000, 3)]
            return !blocked.contains { net, len in a & (~UInt32(0) << UInt32(32 - len)) == net }
        case .ipv6(let a):
            let top16 = UInt16(truncatingIfNeeded: a >> 112)
            if a <= 1 { return false }                                  // :: and ::1
            if top16 & 0xFE00 == 0xFC00 { return false }                // fc00::/7 unique local
            if top16 & 0xFFC0 == 0xFE80 { return false }                // fe80::/10 link-local
            if top16 & 0xFF00 == 0xFF00 { return false }                // ff00::/8 multicast
            return top16 & 0xE000 == 0x2000                             // 2000::/3 global unicast
        default:
            return false
        }
    }

    /// `"23028 | 216.90.108.0/24 | US | arin | 1998-09-25"`; several origins ("701 1239 | …") keep the first.
    public static func parseOrigin(_ txt: String) -> Origin? {
        let f = fields(txt)
        guard f.count >= 5, let asn = f[0].split(separator: " ").first.flatMap({ UInt32($0) }) else { return nil }
        return Origin(asn: asn, prefix: UntrustedText.display(f[1], maxLength: 64), country: UntrustedText.display(f[2], maxLength: 8),
                      registry: UntrustedText.display(f[3], maxLength: 16), allocated: UntrustedText.display(f[4], maxLength: 16))
    }

    /// `"23028 | US | arin | 2002-01-04 | TEAM-CYMRU - Team Cymru Inc., US"` → the name, last field.
    public static func parseASName(_ txt: String) -> String? {
        let f = fields(txt)
        guard f.count >= 5, !f[4].isEmpty else { return nil }
        return UntrustedText.display(f[4], maxLength: 128)
    }

    static func fields(_ txt: String) -> [String] {
        txt.split(separator: "|", omittingEmptySubsequences: false).map { String($0).trimmingWhitespace() }
    }
}

/// Classic WHOIS (port 43) replies: free text, mostly `Key: value` lines.
public enum WhoisText {
    public static let maxBytes = 65_536

    /// `Key: value` pairs in order; comment lines (`%`, `#`, `>>>`) and URLs mistaken for keys are skipped.
    public static func fields(_ text: String) -> [(key: String, value: String)] {
        var out: [(String, String)] = []
        for raw in text.split(whereSeparator: { $0 == "\n" || $0 == "\r" }).prefix(2000) {
            let line = String(raw).trimmingWhitespace()
            if line.isEmpty || line.hasPrefix("%") || line.hasPrefix("#") || line.hasPrefix(">>>") { continue }
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = line[..<colon].trimmingWhitespace()
            let value = line[line.index(after: colon)...].trimmingWhitespace()
            guard !key.isEmpty, key.count <= 64, !value.isEmpty, !value.hasPrefix("//") else { continue }
            out.append((UntrustedText.display(key, maxLength: 64), UntrustedText.display(value, maxLength: 255)))
        }
        return out
    }

    /// IANA's reply for a TLD names its WHOIS server on a `whois:` (or `refer:`) line.
    public static func referral(_ text: String) -> String? {
        for (k, v) in fields(text) where ["whois", "refer"].contains(k.lowercased()) {
            let host = v.lowercased()
            if host.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") }), host.contains(".") {
                return host
            }
        }
        return nil
    }

    /// The first value whose key matches one of `names` (case-insensitive, `contains`).
    public static func first(_ fields: [(key: String, value: String)], _ names: [String]) -> String? {
        fields.first { f in names.contains { f.key.lowercased().contains($0) } }?.value
    }

    public static func all(_ fields: [(key: String, value: String)], _ names: [String]) -> [String] {
        fields.filter { f in names.contains { f.key.lowercased().contains($0) } }.map(\.value)
    }
}

extension StringProtocol {
    func trimmingWhitespace() -> String {
        var s = Substring(self)
        while let c = s.first, c.isWhitespace { s.removeFirst() }
        while let c = s.last, c.isWhitespace { s.removeLast() }
        return String(s)
    }
}
