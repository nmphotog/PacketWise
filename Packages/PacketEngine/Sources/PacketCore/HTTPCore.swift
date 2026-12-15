// HTTP tool: the parts that need no networking. Header text the user types, which headers are
// secrets (never saved to History), whether a body is text, and TLS version and cipher names.

public struct HTTPHeader: Codable, Sendable, Equatable, Hashable {
    public var name: String
    public var value: String
    public init(name: String, value: String) { self.name = name; self.value = value }

    /// Credentials and session secrets. Shown live, never saved: History keeps "redacted, N characters".
    public var isSensitive: Bool { HTTPHeader.isSensitive(name) }

    public static func isSensitive(_ name: String) -> Bool {
        let n = name.lowercased()
        if ["authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key", "apikey"].contains(n) { return true }
        return ["token", "secret", "password", "passwd", "session", "csrf", "xsrf"].contains { n.contains($0) }
    }

    /// The same header with a secret value replaced by its length.
    public var redacted: HTTPHeader {
        isSensitive ? HTTPHeader(name: name, value: "(redacted, \(value.count) characters)") : self
    }
}

public enum HTTPHeaderText {
    /// Headers the system sets itself; typing them would be ignored or would break the request.
    public static let managed: Set<String> = ["host", "content-length", "connection", "transfer-encoding", "upgrade", "keep-alive", "te"]

    public struct Parsed: Equatable, Sendable {
        public var headers: [HTTPHeader]
        public var problems: [String]
    }

    /// One header per line, "Name: value". Blank lines are skipped; anything else that isn't a valid
    /// header is reported by line number rather than silently dropped.
    public static func parse(_ text: String) -> Parsed {
        var headers: [HTTPHeader] = []
        var problems: [String] = []
        for (i, raw) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
            let line = raw.trimmingWhitespace()
            if line.isEmpty { continue }
            guard let colon = line.firstIndex(of: ":") else { problems.append("Line \(i + 1): no colon"); continue }
            let name = String(line[..<colon]).trimmingWhitespace()
            let value = String(line[line.index(after: colon)...]).trimmingWhitespace()
            guard !name.isEmpty, name.unicodeScalars.allSatisfy(isTokenChar) else { problems.append("Line \(i + 1): not a header name"); continue }
            guard value.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F || $0 == "\t" }) else {
                problems.append("Line \(i + 1): control characters in the value"); continue
            }
            if managed.contains(name.lowercased()) { problems.append("Line \(i + 1): \(name) is set by the system"); continue }
            headers.append(HTTPHeader(name: name, value: value))
        }
        if headers.count > 50 { problems.append("At most 50 headers"); headers = Array(headers.prefix(50)) }
        return Parsed(headers: headers, problems: problems)
    }

    /// RFC 9110 "tchar".
    static func isTokenChar(_ u: Unicode.Scalar) -> Bool {
        switch u {
        case "a"..."z", "A"..."Z", "0"..."9": true
        case "!", "#", "$", "%", "&", "'", "*", "+", "-", ".", "^", "_", "`", "|", "~": true
        default: false
        }
    }
}

public enum HTTPMethod {
    public static let all = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
    public static func takesBody(_ m: String) -> Bool { ["POST", "PUT", "PATCH", "DELETE"].contains(m) }
}

public enum HTTPBody {
    /// Whether a body should be shown as text: by its Content-Type, or, with none, by its first bytes.
    public static func isText(contentType: String?, firstBytes: [UInt8]) -> Bool {
        if let ct = contentType?.lowercased() {
            let mime = ct.split(separator: ";").first.map { String($0).trimmingWhitespace() } ?? ct
            if mime.hasPrefix("text/") { return true }
            if mime.hasSuffix("+json") || mime.hasSuffix("+xml") { return true }
            if ["application/json", "application/xml", "application/javascript", "application/x-www-form-urlencoded",
                "application/problem+json", "application/ld+json", "image/svg+xml"].contains(mime) { return true }
            if !mime.isEmpty && mime != "application/octet-stream" { return false }
        }
        let head = firstBytes.prefix(512)
        guard !head.contains(0) else { return false }
        // A multibyte character cut off at the 512-byte mark is fine: try dropping up to 3 bytes.
        let cut = head.count == 512 ? 3 : 0
        return (0...cut).contains { String(validating: head.dropLast($0), as: UTF8.self) != nil }
    }

    /// Display-safe text: tabs become spaces, each line sanitized, at most `maxLines` lines.
    public static func preview(_ bytes: [UInt8], maxLines: Int = 2000) -> String {
        let text = String(decoding: bytes, as: UTF8.self)
        var lines: [String] = []
        for line in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            if lines.count == maxLines { lines.append("…"); break }
            lines.append(UntrustedText.display(String(line).replacing("\t", with: "    "), maxLength: 2000))
        }
        return lines.joined(separator: "\n")
    }
}

public enum HTTPStatus {
    /// The standard reason phrase (RFC 9110 and friends), for display next to the code.
    public static func reason(_ code: Int) -> String? { reasons[code] }

    static let reasons: [Int: String] = [
        100: "Continue", 101: "Switching Protocols", 103: "Early Hints",
        200: "OK", 201: "Created", 202: "Accepted", 203: "Non-Authoritative Information", 204: "No Content",
        205: "Reset Content", 206: "Partial Content",
        300: "Multiple Choices", 301: "Moved Permanently", 302: "Found", 303: "See Other", 304: "Not Modified",
        307: "Temporary Redirect", 308: "Permanent Redirect",
        400: "Bad Request", 401: "Unauthorized", 402: "Payment Required", 403: "Forbidden", 404: "Not Found",
        405: "Method Not Allowed", 406: "Not Acceptable", 407: "Proxy Authentication Required", 408: "Request Timeout",
        409: "Conflict", 410: "Gone", 411: "Length Required", 412: "Precondition Failed", 413: "Content Too Large",
        414: "URI Too Long", 415: "Unsupported Media Type", 416: "Range Not Satisfiable", 417: "Expectation Failed",
        418: "I'm a teapot", 421: "Misdirected Request", 422: "Unprocessable Content", 425: "Too Early",
        426: "Upgrade Required", 428: "Precondition Required", 429: "Too Many Requests",
        431: "Request Header Fields Too Large", 451: "Unavailable For Legal Reasons",
        500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable",
        504: "Gateway Timeout", 505: "HTTP Version Not Supported", 511: "Network Authentication Required",
    ]
}

public enum TLSNames {
    public static func version(_ v: UInt16) -> String {
        switch v {
        case 0x0300: "SSL 3.0"
        case 0x0301: "TLS 1.0"
        case 0x0302: "TLS 1.1"
        case 0x0303: "TLS 1.2"
        case 0x0304: "TLS 1.3"
        case 0xFEFF: "DTLS 1.0"
        case 0xFEFD: "DTLS 1.2"
        default: hex(v)
        }
    }

    /// Old versions get flagged; the flag is a fact (deprecated by RFC 8996), not a vulnerability claim.
    public static func isDeprecated(_ v: UInt16) -> Bool { v == 0x0300 || v == 0x0301 || v == 0x0302 }

    public static func cipher(_ c: UInt16) -> String {
        if let n = ciphers[c] { return "TLS_" + n }
        return hex(c)
    }

    static let ciphers: [UInt16: String] = [
        0x1301: "AES_128_GCM_SHA256", 0x1302: "AES_256_GCM_SHA384", 0x1303: "CHACHA20_POLY1305_SHA256",
        0xC02B: "ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02C: "ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xC02F: "ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC030: "ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xCCA8: "ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCA9: "ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0xC009: "ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC00A: "ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        0xC013: "ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0xC023: "ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xC024: "ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        0xC027: "ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xC028: "ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        0x009C: "RSA_WITH_AES_128_GCM_SHA256", 0x009D: "RSA_WITH_AES_256_GCM_SHA384",
        0x002F: "RSA_WITH_AES_128_CBC_SHA", 0x0035: "RSA_WITH_AES_256_CBC_SHA",
        0x003C: "RSA_WITH_AES_128_CBC_SHA256", 0x003D: "RSA_WITH_AES_256_CBC_SHA256",
        0x000A: "RSA_WITH_3DES_EDE_CBC_SHA",
    ]

    static func hex(_ v: UInt16) -> String {
        let digits = Array("0123456789ABCDEF")
        return "0x" + String([12, 8, 4, 0].map { digits[Int((v >> UInt16($0)) & 0xF)] })
    }
}
