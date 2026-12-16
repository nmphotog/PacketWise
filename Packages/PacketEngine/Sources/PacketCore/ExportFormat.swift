// Export contract (DESIGN_V1 §6): CSV columns defined once per tool, a CSV writer that is safe to
// open in a spreadsheet, file names that survive any file system, and the SHA-256 manifest in
// `sha256sum` format so `sha256sum -c MANIFEST.sha256` verifies a folder anywhere. No Foundation.

public enum CSV {
    /// One RFC 4180 line (CRLF-terminated). Cells that a spreadsheet would run as a formula
    /// (starting with = + - @, tab or CR) get a leading apostrophe: network data is untrusted,
    /// and a hostname like `=HYPERLINK(…)` must stay text. Negative numbers are left alone.
    public static func line(_ cells: [String]) -> String {
        cells.map(cell).joined(separator: ",") + "\r\n"
    }

    public static func cell(_ raw: String) -> String {
        var s = raw
        if let f = s.unicodeScalars.first, ["=", "+", "-", "@", "\t", "\r"].contains(f), !isNumber(s) { s = "'" + s }
        let needsQuotes = s.contains { $0 == "," || $0 == "\"" || $0 == "\n" || $0 == "\r" || $0 == "\r\n" } || s.hasPrefix(" ") || s.hasSuffix(" ")
        guard needsQuotes else { return s }
        return "\"" + s.replacing("\"", with: "\"\"") + "\""
    }

    static func isNumber(_ s: String) -> Bool {
        var seenDigit = false, seenDot = false
        for (i, c) in s.enumerated() {
            if c.isASCII && c.isNumber { seenDigit = true; continue }
            if c == "." && !seenDot { seenDot = true; continue }
            if (c == "-" || c == "+") && i == 0 { continue }
            return false
        }
        return seenDigit
    }

    public static func document(header: [String], rows: [[String]]) -> String {
        line(header) + rows.map(line).joined()
    }
}

public enum ExportColumns {
    public static let runs = ["run_id", "tool", "target", "started_utc", "ended_utc", "status", "site", "summary",
                              "packets_sent", "bytes_sent", "sha256", "integrity", "notes"]
    public static let discoverHosts = ["run_id", "address", "name", "bonjour_name", "netbios_name", "workgroup", "mac",
                                       "services", "latency_ms", "found_by", "reply_ttl", "this_device"]
    public static let pingReplies = ["run_id", "target", "seq", "rtt_ms", "ttl", "ip_id", "from", "problem"]
    public static let traceHops = ["run_id", "target", "hop", "probe", "kind", "address", "rtt_ms", "name", "origin_as"]
    public static let ports = ["run_id", "target", "port", "service", "outcome", "rtt_ms"]
    public static let dnsRecords = ["run_id", "query", "query_type", "server", "rcode", "name", "type", "ttl", "data", "error"]
    public static let identify = ["run_id", "target", "address", "verdict", "confidence", "signs_agree", "signs_disagree",
                                  "reply_ttl", "open_ports", "reverse_dns", "netbios"]
    public static let http = ["run_id", "method", "url", "final_url", "status", "reason", "protocol", "remote", "total_ms",
                              "body_bytes", "body_sha256", "tls_version", "trusted", "certificate_errors_ignored", "error"]
    public static let tlsCertificates = ["run_id", "host", "port", "tls_version", "cipher", "trusted", "position", "subject",
                                         "issuer", "not_before_utc", "not_after_utc", "key", "signature", "sha256", "names"]
    public static let timeChecks = ["run_id", "server", "address", "offset_ms", "delay_ms", "stratum", "reference",
                                    "leap", "root_dispersion_ms", "verdict", "error"]
    public static let wake = ["run_id", "mac", "destination", "port", "packets_sent", "interface", "error"]
    public static let whois = ["run_id", "query", "kind", "name", "registrar", "organization", "registry", "country",
                               "created_utc", "expires_utc", "origin_as", "source"]
}

public enum ExportNames {
    /// A file-name-safe piece: letters, digits, dot, dash and underscore; everything else becomes "-".
    public static func safe(_ s: String, maxLength: Int = 48) -> String {
        var out = ""
        for u in s.unicodeScalars {
            let ok = (u.value < 128) && (("a"..."z").contains(u) || ("A"..."Z").contains(u) || ("0"..."9").contains(u) || u == "." || u == "_" || u == "-")
            let c: Character = ok ? Character(u) : "-"
            if c == "-" && out.hasSuffix("-") { continue }
            out.append(c)
        }
        while out.hasPrefix("-") || out.hasPrefix(".") { out.removeFirst() }
        while out.hasSuffix("-") || out.hasSuffix(".") { out.removeLast() }
        if out.count > maxLength { out = String(out.prefix(maxLength)) }
        return out.isEmpty ? "x" : out
    }
}

public enum Manifest {
    /// `sha256sum` text: "<64 lowercase hex>  <path>", sorted by path, LF line endings.
    public static func text(_ files: [(path: String, sha256: String)]) -> String {
        files.sorted { $0.path < $1.path }.map { "\($0.sha256)  \($0.path)\n" }.joined()
    }
}
