// Identify: what a host probably is, from facts it gives away. Pure rules, no networking.
// Every piece of evidence says where it came from, what it means, and how much it counts.
// Facts only: no vulnerability or end-of-life matching (owner, 2026-12-15).

/// The family a piece of evidence points at. Kept coarse on purpose: a guess can't be finer than its evidence.
public enum DeviceFamily: String, Codable, Sendable, CaseIterable {
    case linux = "Linux"
    case bsd = "BSD"
    case apple = "Apple"
    case windows = "Windows"
    case cisco = "Cisco"
    case networkGear = "Network gear"
    case printer = "Printer"
    case embedded = "Embedded device"
}

public struct Evidence: Codable, Sendable, Equatable {
    public enum Weight: Int, Codable, Sendable, Comparable {
        case weak = 1, medium = 2, strong = 3
        public static func < (a: Weight, b: Weight) -> Bool { a.rawValue < b.rawValue }
        public var label: String { switch self { case .weak: "weak"; case .medium: "medium"; case .strong: "strong" } }
    }
    public var source: String          // "SSH banner · port 22"
    public var fact: String            // what was seen, verbatim (sanitized)
    public var meaning: String         // what it suggests, in plain words
    public var weight: Weight
    public var supports: [DeviceFamily]
    public var detail: String?         // a finer name the fact itself states ("Ubuntu", "IOS")

    public init(source: String, fact: String, meaning: String, weight: Weight, supports: [DeviceFamily], detail: String? = nil) {
        self.source = source; self.fact = fact; self.meaning = meaning; self.weight = weight
        self.supports = supports; self.detail = detail
    }
}

public struct Verdict: Codable, Sendable, Equatable {
    public enum Confidence: String, Codable, Sendable { case high = "High", medium = "Medium", low = "Low", none = "Not enough to say" }
    public var family: DeviceFamily?
    public var detail: String?
    public var confidence: Confidence
    public var agreeing: Int
    public var disagreeing: Int
    /// Set when the evidence fits several families equally: the verdict names them all, never just one.
    public var alternatives: [DeviceFamily]? = nil

    public var label: String {
        if let alts = alternatives, alts.count > 1 {
            let names = alts.map(\.rawValue)
            let list = names.count == 2 ? names.joined(separator: " or ")
                : names.dropLast().joined(separator: ", ") + " or " + names.last!
            let unixLike: Set<DeviceFamily> = [.linux, .bsd, .apple]
            return Set(alts).isSubset(of: unixLike) ? "Unix-like (\(list))" : list
        }
        guard let family else { return "Unknown" }
        return detail.map { "\(family.rawValue) · \($0)" } ?? family.rawValue
    }
}

// MARK: - TTL

public enum TTLHint {
    public struct Guess: Codable, Sendable, Equatable {
        public var initial: Int
        public var hops: Int
        public var short: String     // for a Discover row
    }

    /// Hosts start at 32, 64, 128 or 255 and every router subtracts one.
    public static func guess(_ ttl: Int) -> Guess? {
        guard (1...255).contains(ttl) else { return nil }
        let initial = [32, 64, 128, 255].first { $0 >= ttl }!
        let short = switch initial {
        case 32: "embedded?"
        case 64: "Unix-like"
        case 128: "Windows"
        default: "network gear"
        }
        return Guess(initial: initial, hops: initial - ttl, short: short)
    }

    static func evidence(_ ttl: Int) -> Evidence? {
        guard let g = guess(ttl) else { return nil }
        let fact = "\(ttl) (sent with \(g.initial), \(g.hops) hop\(g.hops == 1 ? "" : "s"))"
        switch g.initial {
        case 64:
            return Evidence(source: "Reply TTL", fact: fact, meaning: "Linux, macOS, iOS, BSD and much network gear start at 64. Windows starts at 128.",
                            weight: .medium, supports: [.linux, .bsd, .apple, .networkGear, .printer, .embedded])
        case 128:
            return Evidence(source: "Reply TTL", fact: fact, meaning: "Windows starts at 128.", weight: .medium, supports: [.windows])
        case 255:
            return Evidence(source: "Reply TTL", fact: fact, meaning: "Cisco IOS and many routers and switches start at 255.",
                            weight: .medium, supports: [.cisco, .networkGear])
        default:
            return Evidence(source: "Reply TTL", fact: fact, meaning: "Some older or embedded stacks start at 32.", weight: .weak, supports: [.embedded])
        }
    }
}

// MARK: - Rules

public enum IdentifyRules {

    public static func fromTTL(_ ttl: Int?) -> Evidence? { ttl.flatMap(TTLHint.evidence) }

    public static func fromIPID(_ p: IPIDPattern) -> Evidence? {
        let source = "IP ID pattern"
        switch p {
        case .tooFew: return nil
        case .random:
            return Evidence(source: source, fact: "random", meaning: "Modern Linux, BSD and Apple systems randomize it.",
                            weight: .medium, supports: [.linux, .bsd, .apple])
        case .zero:
            return Evidence(source: source, fact: "always 0", meaning: "Linux sends 0 on many packets that can't be fragmented.",
                            weight: .medium, supports: [.linux, .embedded])
        case .steady, .rising:
            return Evidence(source: source, fact: p.label, meaning: "A counter that climbs: common on Windows and network gear, and Linux does it too for repeated pings from one sender.",
                            weight: .weak, supports: [.windows, .cisco, .networkGear, .printer, .embedded, .linux])
        case .constant:
            return Evidence(source: source, fact: p.label, meaning: "The same value every time: usually a small embedded stack.",
                            weight: .weak, supports: [.embedded, .printer])
        }
    }

    /// What a service said first (or answered to HEAD). `text` is already display-safe.
    public static func fromBanner(port: UInt16, text: String) -> Evidence? {
        let t = text.lowercased()
        let firstLine = String(text.split(whereSeparator: \.isNewline).first ?? "")

        // SSH: "SSH-2.0-<software> <comments>"
        if t.hasPrefix("ssh-") {
            let src = "SSH banner · port \(port)"
            if t.contains("cisco") {
                return Evidence(source: src, fact: firstLine, meaning: "Cisco's own SSH server.", weight: .strong, supports: [.cisco], detail: "IOS")
            }
            if t.contains("openssh_for_windows") {
                return Evidence(source: src, fact: firstLine, meaning: "OpenSSH built for Windows.", weight: .strong, supports: [.windows])
            }
            for (needle, family, detail) in [("ubuntu", DeviceFamily.linux, "Ubuntu"), ("debian", .linux, "Debian"), ("raspbian", .linux, "Raspberry Pi OS"),
                                             ("freebsd", .bsd, "FreeBSD"), ("openbsd", .bsd, "OpenBSD"), ("netbsd", .bsd, "NetBSD")]
                where t.contains(needle) {
                return Evidence(source: src, fact: firstLine, meaning: "The server names its own OS.", weight: .strong, supports: [family], detail: detail)
            }
            if t.contains("dropbear") {
                return Evidence(source: src, fact: firstLine, meaning: "Dropbear, the small SSH server in routers and embedded Linux.",
                                weight: .medium, supports: [.embedded, .linux, .networkGear])
            }
            if t.contains("rosssh") {
                return Evidence(source: src, fact: firstLine, meaning: "MikroTik RouterOS.", weight: .strong, supports: [.networkGear], detail: "MikroTik")
            }
            return Evidence(source: src, fact: firstLine, meaning: "An SSH server; the version line doesn't name an OS.",
                            weight: .weak, supports: [.linux, .bsd, .apple, .networkGear])
        }

        // HTTP: status line and headers from HEAD /
        if t.hasPrefix("http/") {
            let src = "HTTP · port \(port)"
            let server = header("server", in: text)
            let fact = server.map { "Server: \($0)" } ?? firstLine
            let s = (server ?? "").lowercased()
            if s.contains("cisco") {
                return Evidence(source: src, fact: fact, meaning: "Cisco's built-in web server.", weight: .strong, supports: [.cisco], detail: "IOS")
            }
            if s.contains("microsoft-iis") || s.contains("microsoft-httpapi") {
                return Evidence(source: src, fact: fact, meaning: "Microsoft's web server: Windows.", weight: .strong, supports: [.windows])
            }
            if s.contains("hp http server") || s.contains("hp-chaisoe") || s.contains("epson") || s.contains("brother") || s.contains("xerox") {
                return Evidence(source: src, fact: fact, meaning: "A printer's built-in web page.", weight: .strong, supports: [.printer])
            }
            for (needle, detail) in [("ubuntu", "Ubuntu"), ("debian", "Debian"), ("centos", "CentOS"), ("red hat", "Red Hat"), ("fedora", "Fedora")] where s.contains(needle) {
                return Evidence(source: src, fact: fact, meaning: "The web server names its OS.", weight: .strong, supports: [.linux], detail: detail)
            }
            if s.contains("rompager") || s.contains("goahead") || s.contains("boa") || s.contains("mini_httpd") || s.contains("micro_httpd") {
                return Evidence(source: src, fact: fact, meaning: "A tiny web server typical of routers, cameras and other embedded gear.",
                                weight: .medium, supports: [.embedded, .networkGear])
            }
            if s.contains("nginx") || s.contains("apache") || s.contains("lighttpd") || s.contains("caddy") {
                return Evidence(source: src, fact: fact, meaning: "Web server software, as it reports itself.", weight: .weak, supports: [.linux, .bsd])
            }
            return server == nil ? nil : Evidence(source: src, fact: fact, meaning: "Web server software, as it reports itself.", weight: .weak, supports: [])
        }

        // Telnet, FTP, SMTP greetings
        if t.contains("user access verification") {
            return Evidence(source: "Telnet · port \(port)", fact: "User Access Verification",
                            meaning: "Cisco IOS's login prompt. PacketWise read it and disconnected.", weight: .strong, supports: [.cisco], detail: "IOS")
        }
        if t.contains("mikrotik") {
            return Evidence(source: "Banner · port \(port)", fact: firstLine, meaning: "MikroTik RouterOS.", weight: .strong, supports: [.networkGear], detail: "MikroTik")
        }
        if t.contains("microsoft ftp service") || t.contains("microsoft esmtp") || t.contains("microsoft exchange") {
            return Evidence(source: "Banner · port \(port)", fact: firstLine, meaning: "A Microsoft server: Windows.", weight: .strong, supports: [.windows])
        }
        if t.contains("vsftpd") || t.contains("postfix") || t.contains("exim") || t.contains("proftpd") || t.contains("pure-ftpd") {
            return Evidence(source: "Banner · port \(port)", fact: firstLine, meaning: "Server software usually run on Linux or BSD.",
                            weight: .weak, supports: [.linux, .bsd])
        }
        return nil
    }

    /// Ports that answer at all say something on their own.
    public static func fromOpenPorts(_ open: Set<UInt16>) -> [Evidence] {
        var out: [Evidence] = []
        if open.contains(3389) {
            out.append(Evidence(source: "Open port 3389", fact: "Remote Desktop", meaning: "Windows Remote Desktop.", weight: .medium, supports: [.windows]))
        } else if open.contains(445) {
            out.append(Evidence(source: "Open port 445", fact: "SMB file sharing", meaning: "Windows, or a Linux or NAS running Samba.",
                                weight: .weak, supports: [.windows, .linux]))
        }
        if open.contains(9100) {
            out.append(Evidence(source: "Open port 9100", fact: "raw printing (JetDirect)", meaning: "A network printer.", weight: .medium, supports: [.printer]))
        }
        if open.contains(62078) {
            out.append(Evidence(source: "Open port 62078", fact: "iPhone sync service", meaning: "An iPhone or iPad.", weight: .medium, supports: [.apple], detail: "iPhone or iPad"))
        }
        if open.contains(548) {
            out.append(Evidence(source: "Open port 548", fact: "AFP file sharing", meaning: "A Mac or an older Apple-compatible NAS.", weight: .weak, supports: [.apple]))
        }
        return out
    }

    /// Bonjour service types (`_ipp._tcp`) and NetBIOS answers.
    public static func fromNames(bonjourTypes: [String], netbios: String?) -> [Evidence] {
        var out: [Evidence] = []
        let types = Set(bonjourTypes.map { $0.lowercased() })
        if !types.isDisjoint(with: ["_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp"]) {
            out.append(Evidence(source: "Bonjour", fact: types.sorted().joined(separator: ", "), meaning: "It advertises printing.", weight: .strong, supports: [.printer]))
        } else if !types.isDisjoint(with: ["_airplay._tcp", "_raop._tcp", "_companion-link._tcp", "_device-info._tcp"]) {
            out.append(Evidence(source: "Bonjour", fact: types.sorted().joined(separator: ", "), meaning: "Apple services (AirPlay and friends).",
                                weight: .medium, supports: [.apple]))
        }
        if let n = netbios {
            out.append(Evidence(source: "NetBIOS", fact: n, meaning: "Answers Windows name queries: Windows, or Samba on Linux or a NAS.",
                                weight: .weak, supports: [.windows, .linux]))
        }
        return out
    }

    /// The family with the most weight behind it wins. Confidence comes from how strong and how
    /// unanimous the evidence is; anything pointing elsewhere is counted and lowers it.
    public static func verdict(_ evidence: [Evidence]) -> Verdict {
        let scored = evidence.filter { !$0.supports.isEmpty }
        var score: [DeviceFamily: Int] = [:]
        for e in scored { for f in e.supports { score[f, default: 0] += e.weight.rawValue } }
        guard let best = score.max(by: { a, b in a.value != b.value ? a.value < b.value : a.key.rawValue > b.key.rawValue })?.key else {
            return Verdict(family: nil, detail: nil, confidence: .none, agreeing: 0, disagreeing: 0)
        }
        let agreeing = scored.filter { $0.supports.contains(best) }
        let disagreeing = scored.filter { !$0.supports.contains(best) }

        // A tie means the signs can't tell these families apart: say all of them, with low confidence.
        let top = score[best]!
        let tied = DeviceFamily.allCases.filter { score[$0] == top }
        if tied.count > 1 {
            return Verdict(family: best, detail: nil, confidence: .low, agreeing: agreeing.count,
                           disagreeing: disagreeing.count, alternatives: tied)
        }

        // Medium or High needs at least one sign that rules out the runner-up. Signs that fit the
        // runner-up just as well (TTL 64, a random IP ID) can agree, but can't decide.
        let runnerUp = score.filter { $0.key != best }.max { $0.value < $1.value }?.key
        let decides = runnerUp.map { r in agreeing.contains { !$0.supports.contains(r) } } ?? true
        let detail = agreeing.filter { $0.detail != nil }.max { $0.weight < $1.weight }?.detail
        let hasStrong = agreeing.contains { $0.weight == .strong }
        let strongAgainst = disagreeing.contains { $0.weight == .strong }
        let confidence: Verdict.Confidence
        if !decides { confidence = .low }
        else if hasStrong && agreeing.count >= 2 && !strongAgainst && disagreeing.count <= 1 { confidence = .high }
        else if (hasStrong || agreeing.count >= 2) && !strongAgainst { confidence = .medium }
        else { confidence = .low }
        return Verdict(family: best, detail: detail, confidence: confidence, agreeing: agreeing.count, disagreeing: disagreeing.count)
    }

    /// `Server:` and other headers from an HTTP reply.
    public static func header(_ name: String, in text: String) -> String? {
        for line in text.split(whereSeparator: \.isNewline) {
            guard let colon = line.firstIndex(of: ":") else { continue }
            if line[..<colon].lowercased() == name {
                return String(line[line.index(after: colon)...]).trimmingWhitespace()
            }
        }
        return nil
    }
}

/// The ports Identify reads by default: common greeting ports, plus a few whose presence alone tells something.
public enum IdentifyPorts {
    public static let standard: [UInt16] = [21, 22, 23, 25, 80, 443, 445, 548, 3389, 8000, 8080, 9100, 62078]
    /// Plain-HTTP ports get one HEAD / (a browser or monitor sends the same).
    public static let http: Set<UInt16> = [80, 8000, 8080]
}
