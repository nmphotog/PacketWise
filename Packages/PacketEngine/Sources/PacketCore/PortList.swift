/// Port lists for the Ports tool: "22, 80, 443, 8000-8010" → [22, 80, 443, 8000…8010].
/// Targeted, not sweeping: one host, and at most `PortList.limit` ports per check.
public enum PortList {
    public static let limit = 256

    public enum ParseError: Error, Equatable {
        case badToken(String)
        case outOfRange(String)
        case tooMany(Int)
        case empty
    }

    /// Ports in the order typed, duplicates dropped.
    public static func parse(_ text: String) throws -> [UInt16] {
        var out: [UInt16] = []
        var seen = Set<UInt16>()
        let tokens = text.split { $0 == "," || $0 == " " || $0 == "\n" || $0 == "\t" }
        for raw in tokens {
            let token = String(raw)
            let parts = token.split(separator: "-", omittingEmptySubsequences: false)
            guard parts.count == 1 || parts.count == 2 else { throw ParseError.badToken(token) }
            guard let lo = Int(parts[0]), let hi = Int(parts.count == 2 ? parts[1] : parts[0]) else {
                throw ParseError.badToken(token)
            }
            guard (1...65535).contains(lo), (1...65535).contains(hi), lo <= hi else { throw ParseError.outOfRange(token) }
            guard hi - lo < limit else { throw ParseError.tooMany(hi - lo + 1) }
            for p in lo...hi where seen.insert(UInt16(p)).inserted {
                out.append(UInt16(p))
                if out.count > limit { throw ParseError.tooMany(out.count) }
            }
        }
        guard !out.isEmpty else { throw ParseError.empty }
        return out
    }

    public struct Preset: Sendable, Identifiable {
        public let name: String
        public let ports: String
        public var id: String { name }
    }

    public static let presets: [Preset] = [
        Preset(name: "Web", ports: "80, 443, 8080, 8443"),
        Preset(name: "Remote admin", ports: "22, 23, 3389, 5900, 5985, 5986"),
        Preset(name: "Mail", ports: "25, 110, 143, 465, 587, 993, 995"),
        Preset(name: "File sharing", ports: "21, 139, 445, 548, 2049"),
        Preset(name: "Network gear", ports: "22, 23, 80, 443, 161, 8291, 8443"),
        Preset(name: "Printers", ports: "515, 631, 9100"),
        Preset(name: "Directory", ports: "53, 88, 389, 636, 3268, 3269"),
    ]

    /// Well-known names for the ports the presets and common checks use (TCP).
    public static func service(_ port: UInt16) -> String? {
        switch port {
        case 20: "ftp-data"; case 21: "ftp"; case 22: "ssh"; case 23: "telnet"; case 25: "smtp"
        case 53: "domain"; case 80: "http"; case 88: "kerberos"; case 110: "pop3"; case 111: "rpcbind"
        case 123: "ntp"; case 135: "msrpc"; case 139: "netbios-ssn"; case 143: "imap"; case 161: "snmp"
        case 179: "bgp"; case 389: "ldap"; case 443: "https"; case 445: "microsoft-ds"; case 465: "smtps"
        case 515: "printer"; case 548: "afp"; case 554: "rtsp"; case 587: "submission"; case 631: "ipp"
        case 636: "ldaps"; case 853: "domain-s"; case 993: "imaps"; case 995: "pop3s"; case 1433: "ms-sql"
        case 1521: "oracle"; case 1883: "mqtt"; case 2049: "nfs"; case 3268: "gc"; case 3269: "gc-ssl"
        case 3306: "mysql"; case 3389: "rdp"; case 5060: "sip"; case 5432: "postgresql"; case 5900: "vnc"
        case 5985: "winrm"; case 5986: "winrm-https"; case 6379: "redis"; case 8080: "http-alt"
        case 8291: "winbox"; case 8443: "https-alt"; case 9100: "jetdirect"; case 62078: "iphone-sync"
        default: nil
        }
    }
}
