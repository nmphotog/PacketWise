/// DNS messages (RFC 1035, EDNS0 RFC 6891): building queries and reading answers.
/// Pure byte work with strict bounds checks, so malformed or hostile replies can't crash the app.
public enum DNSType: UInt16, CaseIterable, Sendable {
    case a = 1, ns = 2, cname = 5, soa = 6, ptr = 12, mx = 15, txt = 16, aaaa = 28, srv = 33, caa = 257

    public var label: String {
        switch self {
        case .a: "A"; case .ns: "NS"; case .cname: "CNAME"; case .soa: "SOA"; case .ptr: "PTR"
        case .mx: "MX"; case .txt: "TXT"; case .aaaa: "AAAA"; case .srv: "SRV"; case .caa: "CAA"
        }
    }
}

public enum DNSRcode: UInt8, Sendable {
    case noError = 0, formErr = 1, servFail = 2, nxDomain = 3, notImp = 4, refused = 5
    public var label: String {
        switch self {
        case .noError: "NOERROR"; case .formErr: "FORMERR"; case .servFail: "SERVFAIL"
        case .nxDomain: "NXDOMAIN"; case .notImp: "NOTIMP"; case .refused: "REFUSED"
        }
    }
}

public enum DNSData: Sendable, Equatable {
    case address(String)                       // A, AAAA
    case name(String)                          // CNAME, NS, PTR
    case mx(preference: UInt16, exchange: String)
    case txt([String])
    case soa(mname: String, rname: String, serial: UInt32, refresh: UInt32, retry: UInt32, expire: UInt32, minimum: UInt32)
    case srv(priority: UInt16, weight: UInt16, port: UInt16, target: String)
    case caa(flags: UInt8, tag: String, value: String)
    case other(type: UInt16, bytes: Int)

    public var text: String {
        switch self {
        case .address(let a): a
        case .name(let n): n
        case .mx(let p, let x): "\(p) \(x)"
        case .txt(let parts): parts.map { "\"\($0)\"" }.joined(separator: " ")
        case .soa(let m, let r, let serial, let refresh, let retry, let expire, let min):
            "\(m) \(r) \(serial) \(refresh) \(retry) \(expire) \(min)"
        case .srv(let p, let w, let port, let t): "\(p) \(w) \(port) \(t)"
        case .caa(let f, let tag, let v): "\(f) \(tag) \"\(v)\""
        case .other(let t, let n): "type \(t), \(n) bytes"
        }
    }
}

public struct DNSRecord: Sendable, Equatable {
    public let name: String
    public let type: UInt16
    public let ttl: UInt32
    public let data: DNSData

    public var typeLabel: String { DNSType(rawValue: type)?.label ?? "TYPE\(type)" }
}

public struct DNSResponse: Sendable, Equatable {
    public let id: UInt16
    public let rcode: UInt8
    public let authoritative: Bool
    public let truncated: Bool
    public let recursionAvailable: Bool
    public let answers: [DNSRecord]
    public let authority: [DNSRecord]
    public let additional: [DNSRecord]

    public var rcodeLabel: String { DNSRcode(rawValue: rcode)?.label ?? "RCODE \(rcode)" }
}

public enum DNSCodecError: Error, Equatable { case badName(String), malformed }

public enum DNSCodec {

    /// A standard query, recursion desired, with an EDNS0 OPT record advertising a 1232-byte UDP size.
    public static func query(name: String, type: UInt16, id: UInt16, recursionDesired: Bool = true) throws -> [UInt8] {
        var m: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF),
                          recursionDesired ? 0x01 : 0x00, 0x00,
                          0, 1,   // QDCOUNT
                          0, 0, 0, 0,
                          0, 1]   // ARCOUNT (OPT)
        m += try encodeName(name)
        m += [UInt8(type >> 8), UInt8(type & 0xFF), 0, 1]                 // QTYPE, QCLASS IN
        m += [0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]                      // OPT: root, type 41, size 1232, ttl 0, rdlen 0
        return m
    }

    public static func encodeName(_ name: String) throws -> [UInt8] {
        var n = name
        if n.hasSuffix(".") { n.removeLast() }
        if n.isEmpty { return [0] }
        var out: [UInt8] = []
        for label in n.split(separator: ".", omittingEmptySubsequences: false) {
            let bytes = Array(label.utf8)
            guard !bytes.isEmpty, bytes.count <= 63, bytes.allSatisfy({ $0 < 0x80 }) else { throw DNSCodecError.badName(name) }
            out.append(UInt8(bytes.count))
            out += bytes
        }
        out.append(0)
        guard out.count <= 255 else { throw DNSCodecError.badName(name) }
        return out
    }

    /// "8.8.8.8" → "8.8.8.8.in-addr.arpa" reversed; IPv6 → nibbles under ip6.arpa; anything else unchanged.
    public static func reverseName(for address: String) -> String? {
        if let v4 = IPv4Address.parse(address) {
            return "\(v4 & 0xFF).\((v4 >> 8) & 0xFF).\((v4 >> 16) & 0xFF).\(v4 >> 24).in-addr.arpa"
        }
        if address.contains(":"), let v6 = IPv6Text.parse(address) {
            let nibbles = (0..<32).map { i in String((v6 >> UInt128(4 * i)) & 0xF, radix: 16) }
            return nibbles.joined(separator: ".") + ".ip6.arpa"
        }
        return nil
    }

    public static func parse(_ m: [UInt8]) throws -> DNSResponse {
        var r = Reader(bytes: m)
        let id = try r.u16()
        let flags = try r.u16()
        let qd = Int(try r.u16()), an = Int(try r.u16()), ns = Int(try r.u16()), ar = Int(try r.u16())
        for _ in 0..<qd { _ = try r.name(); _ = try r.u16(); _ = try r.u16() }
        func records(_ count: Int) throws -> [DNSRecord] {
            var out: [DNSRecord] = []
            for _ in 0..<count {
                let name = try r.name()
                let type = try r.u16()
                _ = try r.u16()            // class
                let ttl = try r.u32()
                let len = Int(try r.u16())
                let end = r.offset + len
                guard end <= m.count else { throw DNSCodecError.malformed }
                if type == 41 { r.offset = end; continue }   // OPT pseudo-record: not shown
                let data = try rdata(type: type, reader: &r, end: end)
                r.offset = end
                out.append(DNSRecord(name: name.isEmpty ? "." : name, type: type, ttl: ttl, data: data))
            }
            return out
        }
        let answers = try records(an), authority = try records(ns), additional = try records(ar)
        return DNSResponse(id: id, rcode: UInt8(flags & 0x0F),
                           authoritative: flags & 0x0400 != 0, truncated: flags & 0x0200 != 0,
                           recursionAvailable: flags & 0x0080 != 0,
                           answers: answers, authority: authority, additional: additional)
    }

    private static func rdata(type: UInt16, reader r: inout Reader, end: Int) throws -> DNSData {
        switch DNSType(rawValue: type) {
        case .a?:
            guard end - r.offset == 4 else { throw DNSCodecError.malformed }
            let v = try r.u32()
            return .address(IPv4.string(v))
        case .aaaa?:
            guard end - r.offset == 16 else { throw DNSCodecError.malformed }
            var v: UInt128 = 0
            for _ in 0..<16 { v = v << 8 | UInt128(try r.u8()) }
            return .address(IPv6Text.compressed(v))
        case .cname?, .ns?, .ptr?:
            return .name(try r.name())
        case .mx?:
            let p = try r.u16()
            return .mx(preference: p, exchange: try r.name())
        case .txt?:
            var parts: [String] = []
            while r.offset < end {
                let len = Int(try r.u8())
                parts.append(UntrustedText.display(String(decoding: try r.take(len), as: UTF8.self)))
            }
            return .txt(parts)
        case .soa?:
            let mname = try r.name(), rname = try r.name()
            return .soa(mname: mname, rname: rname, serial: try r.u32(), refresh: try r.u32(),
                        retry: try r.u32(), expire: try r.u32(), minimum: try r.u32())
        case .srv?:
            let p = try r.u16(), w = try r.u16(), port = try r.u16()
            return .srv(priority: p, weight: w, port: port, target: try r.name())
        case .caa?:
            let flags = try r.u8()
            let tagLen = Int(try r.u8())
            let tag = UntrustedText.display(String(decoding: try r.take(tagLen), as: UTF8.self))
            let value = UntrustedText.display(String(decoding: try r.take(end - r.offset), as: UTF8.self))
            return .caa(flags: flags, tag: tag, value: value)
        case nil:
            return .other(type: type, bytes: end - r.offset)
        }
    }

    struct Reader {
        let bytes: [UInt8]
        var offset = 0

        mutating func u8() throws -> UInt8 {
            guard offset < bytes.count else { throw DNSCodecError.malformed }
            defer { offset += 1 }
            return bytes[offset]
        }
        mutating func u16() throws -> UInt16 { UInt16(try u8()) << 8 | UInt16(try u8()) }
        mutating func u32() throws -> UInt32 { UInt32(try u16()) << 16 | UInt32(try u16()) }
        mutating func take(_ n: Int) throws -> [UInt8] {
            guard n >= 0, offset + n <= bytes.count else { throw DNSCodecError.malformed }
            defer { offset += n }
            return Array(bytes[offset..<offset + n])
        }

        /// A possibly compressed name; follows at most 32 pointers so a pointer loop can't hang us.
        mutating func name() throws -> String {
            var labels: [String] = []
            var pos = offset
            var jumped = false
            var jumps = 0
            while true {
                guard pos < bytes.count else { throw DNSCodecError.malformed }
                let len = bytes[pos]
                if len & 0xC0 == 0xC0 {
                    guard pos + 1 < bytes.count, jumps < 32 else { throw DNSCodecError.malformed }
                    let target = Int(len & 0x3F) << 8 | Int(bytes[pos + 1])
                    if !jumped { offset = pos + 2 }
                    jumped = true
                    jumps += 1
                    pos = target
                } else if len == 0 {
                    if !jumped { offset = pos + 1 }
                    return UntrustedText.display(labels.joined(separator: "."))
                } else {
                    let start = pos + 1, end = start + Int(len)
                    guard len < 64, end <= bytes.count else { throw DNSCodecError.malformed }
                    labels.append(String(decoding: bytes[start..<end], as: UTF8.self))
                    pos = end
                }
            }
        }
    }
}
