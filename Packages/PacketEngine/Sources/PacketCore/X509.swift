// A small, strict DER reader and an X.509 certificate decoder. iOS has no certificate field decoder
// (SecCertificateCopyValues is macOS-only), so the TLS inspector reads certificates itself.
// Certificates come from the network: every read is bounds-checked, nesting is limited, and a
// malformed certificate is reported as a problem, never trusted to be well formed. No Foundation.

public struct DERError: Error, Equatable, Sendable, CustomStringConvertible {
    public let description: String
    init(_ d: String) { description = d }
}

/// One TLV: tag byte, value bytes. Indices are into the original buffer.
public struct DERNode: Sendable {
    public let tag: UInt8
    public let value: ArraySlice<UInt8>
    public var isConstructed: Bool { tag & 0x20 != 0 }
    public var contextNumber: UInt8? { tag & 0xC0 == 0x80 ? tag & 0x1F : nil }

    /// The children of a constructed node (or of an OCTET/BIT STRING that wraps DER).
    public func children(depth: Int = 0) throws(DERError) -> [DERNode] {
        guard depth < DER.maxDepth else { throw DERError("nested too deeply") }
        var r = DER.Reader(value)
        var out: [DERNode] = []
        while !r.atEnd {
            out.append(try r.next())
            if out.count > DER.maxChildren { throw DERError("too many elements") }
        }
        return out
    }
}

public enum DER {
    static let maxDepth = 32
    static let maxChildren = 4096

    public enum Tag {
        public static let boolean: UInt8 = 0x01, integer: UInt8 = 0x02, bitString: UInt8 = 0x03, octetString: UInt8 = 0x04
        public static let null: UInt8 = 0x05, oid: UInt8 = 0x06, utf8: UInt8 = 0x0C, printable: UInt8 = 0x13
        public static let t61: UInt8 = 0x14, ia5: UInt8 = 0x16, utcTime: UInt8 = 0x17, generalizedTime: UInt8 = 0x18
        public static let universal: UInt8 = 0x1C, bmp: UInt8 = 0x1E, sequence: UInt8 = 0x30, set: UInt8 = 0x31
    }

    struct Reader {
        let bytes: ArraySlice<UInt8>
        var i: Int
        init(_ b: ArraySlice<UInt8>) { bytes = b; i = b.startIndex }
        var atEnd: Bool { i >= bytes.endIndex }

        mutating func byte() throws(DERError) -> UInt8 {
            guard i < bytes.endIndex else { throw DERError("truncated") }
            defer { i += 1 }
            return bytes[i]
        }

        mutating func next() throws(DERError) -> DERNode {
            let tag = try byte()
            guard tag & 0x1F != 0x1F else { throw DERError("multi-byte tags aren't used in certificates") }
            let first = try byte()
            var length = 0
            if first < 0x80 {
                length = Int(first)
            } else {
                let n = Int(first & 0x7F)
                guard n > 0 else { throw DERError("indefinite length isn't DER") }
                guard n <= 4 else { throw DERError("length too large") }
                for _ in 0..<n { length = length << 8 | Int(try byte()) }
                guard length >= 0x80 else { throw DERError("non-minimal length") }
            }
            guard length <= bytes.endIndex - i else { throw DERError("length runs past the end") }
            let value = bytes[i..<(i + length)]
            i += length
            return DERNode(tag: tag, value: value)
        }
    }

    /// The single element that fills `bytes` exactly.
    public static func parse(_ bytes: ArraySlice<UInt8>) throws(DERError) -> DERNode {
        var r = Reader(bytes)
        let n = try r.next()
        guard r.atEnd else { throw DERError("trailing bytes") }
        return n
    }

    public static func oid(_ v: ArraySlice<UInt8>) throws(DERError) -> String {
        guard let first = v.first, v.count <= 64 else { throw DERError("bad OID") }
        var parts: [UInt64] = []
        var acc: UInt64 = 0
        var started = false
        for b in v {
            if !started && b == 0x80 { throw DERError("bad OID") }   // non-minimal
            started = b & 0x80 != 0
            guard acc < (1 << 56) else { throw DERError("OID arc too large") }
            acc = acc << 7 | UInt64(b & 0x7F)
            if b & 0x80 == 0 { parts.append(acc); acc = 0; started = false }
        }
        guard v.last! & 0x80 == 0 else { throw DERError("bad OID") }
        _ = first
        let head = parts[0]
        let a: UInt64 = head < 40 ? 0 : (head < 80 ? 1 : 2)
        return ([a, head - a * 40] + parts.dropFirst()).map(String.init).joined(separator: ".")
    }

    public static func string(_ n: DERNode) -> String? {
        switch n.tag {
        case Tag.utf8, Tag.printable, Tag.ia5, Tag.t61:
            return String(decoding: n.value, as: UTF8.self)
        case Tag.bmp:
            guard n.value.count % 2 == 0 else { return nil }
            var units: [UInt16] = []
            var it = n.value.makeIterator()
            while let hi = it.next(), let lo = it.next() { units.append(UInt16(hi) << 8 | UInt16(lo)) }
            return String(decoding: units, as: UTF16.self)
        case Tag.universal:
            guard n.value.count % 4 == 0 else { return nil }
            var s = String.UnicodeScalarView()
            var it = n.value.makeIterator()
            while let a = it.next(), let b = it.next(), let c = it.next(), let d = it.next() {
                let v = UInt32(a) << 24 | UInt32(b) << 16 | UInt32(c) << 8 | UInt32(d)
                s.append(Unicode.Scalar(v) ?? "\u{FFFD}")
            }
            return String(s)
        default:
            return nil
        }
    }

    public static func hex(_ v: some Collection<UInt8>, separator: String = ":") -> String {
        let digits = Array("0123456789ABCDEF")
        return v.map { String([digits[Int($0 >> 4)], digits[Int($0 & 0xF)]]) }.joined(separator: separator)
    }

    /// UTCTime or GeneralizedTime (Z only, as RFC 5280 requires) as seconds since 1970.
    public static func time(_ n: DERNode) throws(DERError) -> Int64 {
        let s = Array(n.value)
        func num(_ r: Range<Int>) throws(DERError) -> Int {
            guard r.upperBound <= s.count else { throw DERError("bad time") }
            var v = 0
            for b in s[r] { guard (0x30...0x39).contains(b) else { throw DERError("bad time") }; v = v * 10 + Int(b - 0x30) }
            return v
        }
        let year: Int, o: Int
        switch n.tag {
        case Tag.utcTime:
            guard s.count == 13, s[12] == 0x5A else { throw DERError("bad UTCTime") }
            let yy = try num(0..<2)
            year = yy >= 50 ? 1900 + yy : 2000 + yy
            o = 2
        case Tag.generalizedTime:
            guard s.count == 15, s[14] == 0x5A else { throw DERError("bad GeneralizedTime") }
            year = try num(0..<4)
            o = 4
        default:
            throw DERError("not a time")
        }
        let month = try num(o..<(o + 2)), day = try num((o + 2)..<(o + 4))
        let hour = try num((o + 4)..<(o + 6)), minute = try num((o + 6)..<(o + 8)), second = try num((o + 8)..<(o + 10))
        guard (1...12).contains(month), (1...31).contains(day), hour < 24, minute < 60, second < 61 else { throw DERError("bad time") }
        return Int64(daysFromCivil(year, month, day)) * 86_400 + Int64(hour * 3600 + minute * 60 + second)
    }

    /// Days since 1970-01-01 (Howard Hinnant's algorithm).
    static func daysFromCivil(_ y0: Int, _ m: Int, _ d: Int) -> Int {
        let y = m <= 2 ? y0 - 1 : y0
        let era = (y >= 0 ? y : y - 399) / 400
        let yoe = y - era * 400
        let doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        return era * 146_097 + doe - 719_468
    }
}

// MARK: - X.509

public struct X509Summary: Codable, Sendable, Equatable {
    public var version: Int
    public var serial: String
    public var signatureAlgorithm: String
    public var issuer: String
    public var subject: String
    public var subjectCommonName: String?
    public var notBefore: Int64          // seconds since 1970
    public var notAfter: Int64
    public var publicKey: String         // "RSA 2048", "EC P-256", "Ed25519"
    public var subjectAltNames: [String] // "DNS:…", "IP:…", "email:…", "URI:…"
    public var isCA: Bool?
    public var pathLength: Int?
    public var keyUsage: [String]
    public var extendedKeyUsage: [String]
    public var subjectKeyID: String?
    public var authorityKeyID: String?
    public var ocsp: [String]
    public var caIssuers: [String]
    public var crl: [String]
    public var hasSCTs: Bool
    public var selfIssued: Bool
    public var otherExtensions: [String]
}

public enum X509 {
    public static let maxBytes = 64 * 1024

    public static func decode(_ der: [UInt8]) throws(DERError) -> X509Summary {
        guard der.count <= maxBytes else { throw DERError("certificate too large") }
        let cert = try DER.parse(der[...])
        let top = try seq(cert)
        guard top.count == 3 else { throw DERError("not a certificate") }
        let tbs = try seq(top[0])
        var i = 0
        var version = 1
        if let ctx = tbs.first?.contextNumber, ctx == 0 {
            let v = try tbs[0].children(depth: 2)
            guard v.count == 1, v[0].tag == DER.Tag.integer, v[0].value.count == 1 else { throw DERError("bad version") }
            version = Int(v[0].value.first!) + 1
            i = 1
        }
        guard tbs.count >= i + 6 else { throw DERError("certificate fields missing") }
        guard tbs[i].tag == DER.Tag.integer, !tbs[i].value.isEmpty, tbs[i].value.count <= 64 else { throw DERError("bad serial") }
        let serial = DER.hex(tbs[i].value)
        let sigAlg = try algorithm(tbs[i + 1]).name
        let issuerNode = tbs[i + 2], subjectNode = tbs[i + 4]
        let validity = try seq(tbs[i + 3])
        guard validity.count == 2 else { throw DERError("bad validity") }
        let subjectParts = try name(subjectNode)
        var s = X509Summary(
            version: version, serial: serial, signatureAlgorithm: sigAlg,
            issuer: render(try name(issuerNode)), subject: render(subjectParts),
            subjectCommonName: subjectParts.last { $0.0 == "CN" }?.1,
            notBefore: try DER.time(validity[0]), notAfter: try DER.time(validity[1]),
            publicKey: try publicKey(tbs[i + 5]), subjectAltNames: [], isCA: nil, pathLength: nil,
            keyUsage: [], extendedKeyUsage: [], subjectKeyID: nil, authorityKeyID: nil,
            ocsp: [], caIssuers: [], crl: [], hasSCTs: false,
            selfIssued: issuerNode.value.elementsEqual(subjectNode.value), otherExtensions: [])
        for node in tbs[(i + 6)...] where node.contextNumber == 3 {
            let wrapper = try node.children(depth: 2)
            guard wrapper.count == 1 else { throw DERError("bad extensions") }
            for ext in try seq(wrapper[0], depth: 3) { try extensionInto(&s, ext) }
        }
        return s
    }

    static func seq(_ n: DERNode, depth: Int = 1) throws(DERError) -> [DERNode] {
        guard n.tag == DER.Tag.sequence else { throw DERError("expected a SEQUENCE") }
        return try n.children(depth: depth)
    }

    static func algorithm(_ n: DERNode) throws(DERError) -> (oid: String, name: String, params: DERNode?) {
        let parts = try seq(n, depth: 3)
        guard let first = parts.first, first.tag == DER.Tag.oid else { throw DERError("bad algorithm") }
        let oid = try DER.oid(first.value)
        return (oid, names[oid] ?? oid, parts.count > 1 ? parts[1] : nil)
    }

    /// A Name as (short label, value) pairs in certificate order.
    public static func name(_ n: DERNode) throws(DERError) -> [(String, String)] {
        var out: [(String, String)] = []
        for rdn in try seq(n, depth: 3) {
            guard rdn.tag == DER.Tag.set else { throw DERError("bad name") }
            for atv in try rdn.children(depth: 4) {
                let p = try seq(atv, depth: 5)
                guard p.count == 2, p[0].tag == DER.Tag.oid else { throw DERError("bad name attribute") }
                let oid = try DER.oid(p[0].value)
                let value = DER.string(p[1]) ?? "#" + DER.hex(p[1].value, separator: "")
                out.append((attributeLabels[oid] ?? oid, value))
            }
        }
        return out
    }

    public static func render(_ parts: [(String, String)]) -> String {
        parts.map { "\($0.0)=\($0.1)" }.joined(separator: ", ")
    }

    static func publicKey(_ n: DERNode) throws(DERError) -> String {
        let spki = try seq(n, depth: 2)
        guard spki.count == 2, spki[1].tag == DER.Tag.bitString, let unused = spki[1].value.first, unused == 0 else { throw DERError("bad public key") }
        let alg = try algorithm(spki[0])
        let key = spki[1].value.dropFirst()
        switch alg.oid {
        case "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10":
            let rsa = try seq(try DER.parse(key), depth: 3)
            guard rsa.count == 2, rsa[0].tag == DER.Tag.integer else { throw DERError("bad RSA key") }
            return "RSA \(bitLength(rsa[0].value))"
        case "1.2.840.10045.2.1":
            guard let p = alg.params, p.tag == DER.Tag.oid else { return "EC" }
            let curve = try DER.oid(p.value)
            return "EC " + (curves[curve] ?? curve)
        default:
            return alg.name
        }
    }

    static func bitLength(_ v: ArraySlice<UInt8>) -> Int {
        guard let i = v.firstIndex(where: { $0 != 0 }) else { return 0 }
        return (v.endIndex - i - 1) * 8 + (8 - v[i].leadingZeroBitCount)
    }

    static func extensionInto(_ s: inout X509Summary, _ ext: DERNode) throws(DERError) {
        let p = try seq(ext, depth: 4)
        guard p.count >= 2, p[0].tag == DER.Tag.oid, let valueNode = p.last, valueNode.tag == DER.Tag.octetString else { throw DERError("bad extension") }
        let oid = try DER.oid(p[0].value)
        let inner = { () throws(DERError) -> DERNode in try DER.parse(valueNode.value) }
        switch oid {
        case "2.5.29.17":   // subjectAltName
            for g in try seq(try inner(), depth: 5).prefix(500) {
                switch g.contextNumber {
                case 1: s.subjectAltNames.append("email:" + String(decoding: g.value, as: UTF8.self))
                case 2: s.subjectAltNames.append("DNS:" + String(decoding: g.value, as: UTF8.self))
                case 6: s.subjectAltNames.append("URI:" + String(decoding: g.value, as: UTF8.self))
                case 7: s.subjectAltNames.append("IP:" + ip(g.value))
                default: break
                }
            }
        case "2.5.29.19":   // basicConstraints
            let b = try seq(try inner(), depth: 5)
            s.isCA = false
            for e in b {
                if e.tag == DER.Tag.boolean { s.isCA = e.value.first.map { $0 != 0 } ?? false }
                if e.tag == DER.Tag.integer, e.value.count <= 2 { s.pathLength = e.value.reduce(0) { $0 << 8 | Int($1) } }
            }
        case "2.5.29.15":   // keyUsage
            let bits = try inner()
            guard bits.tag == DER.Tag.bitString else { throw DERError("bad key usage") }
            let data = Array(bits.value.dropFirst())
            for (bit, label) in keyUsageNames.enumerated() {
                let byte = bit / 8
                if byte < data.count, data[byte] & (0x80 >> UInt8(bit % 8)) != 0 { s.keyUsage.append(label) }
            }
        case "2.5.29.37":   // extKeyUsage
            for o in try seq(try inner(), depth: 5).prefix(50) where o.tag == DER.Tag.oid {
                let id = try DER.oid(o.value)
                s.extendedKeyUsage.append(ekuNames[id] ?? id)
            }
        case "2.5.29.14":   // subjectKeyIdentifier
            let k = try inner()
            if k.tag == DER.Tag.octetString { s.subjectKeyID = DER.hex(k.value) }
        case "2.5.29.35":   // authorityKeyIdentifier
            for e in try seq(try inner(), depth: 5) where e.contextNumber == 0 { s.authorityKeyID = DER.hex(e.value) }
        case "1.3.6.1.5.5.7.1.1":   // authorityInfoAccess
            for ad in try seq(try inner(), depth: 5).prefix(20) {
                let a = try seq(ad, depth: 6)
                guard a.count == 2, a[0].tag == DER.Tag.oid, a[1].contextNumber == 6 else { continue }
                let uri = String(decoding: a[1].value, as: UTF8.self)
                switch try DER.oid(a[0].value) {
                case "1.3.6.1.5.5.7.48.1": s.ocsp.append(uri)
                case "1.3.6.1.5.5.7.48.2": s.caIssuers.append(uri)
                default: break
                }
            }
        case "2.5.29.31":   // cRLDistributionPoints: any URI inside
            s.crl += uris(try inner(), depth: 5).prefix(10)
        case "1.3.6.1.4.1.11129.2.4.2":
            s.hasSCTs = true
        default:
            s.otherExtensions.append(extensionNames[oid] ?? oid)
        }
    }

    /// Every [6] URI found anywhere under `n` (used for CRL distribution points).
    static func uris(_ n: DERNode, depth: Int) -> [String] {
        if n.contextNumber == 6 && !n.isConstructed { return [String(decoding: n.value, as: UTF8.self)] }
        guard n.isConstructed, depth < DER.maxDepth, let kids = try? n.children(depth: depth) else { return [] }
        return kids.flatMap { uris($0, depth: depth + 1) }
    }

    static func ip(_ v: ArraySlice<UInt8>) -> String {
        if v.count == 4 { return v.map(String.init).joined(separator: ".") }
        if v.count == 16 {
            let a = Array(v)
            return stride(from: 0, to: 16, by: 2).map { String(UInt16(a[$0]) << 8 | UInt16(a[$0 + 1]), radix: 16, uppercase: true) }.joined(separator: ":")
        }
        return DER.hex(v)
    }

    // MARK: Names

    static let attributeLabels: [String: String] = [
        "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "street", "2.5.4.10": "O",
        "2.5.4.11": "OU", "2.5.4.5": "serialNumber", "2.5.4.17": "postalCode", "2.5.4.12": "title",
        "2.5.4.42": "GN", "2.5.4.4": "SN", "1.2.840.113549.1.9.1": "emailAddress",
        "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID",
        "1.3.6.1.4.1.311.60.2.1.3": "jurisdictionC", "2.5.4.15": "businessCategory",
    ]
    static let names: [String: String] = [
        "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
        "1.2.840.113549.1.1.5": "sha1WithRSAEncryption", "1.2.840.113549.1.1.10": "RSASSA-PSS",
        "1.2.840.113549.1.1.11": "sha256WithRSAEncryption", "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13": "sha512WithRSAEncryption", "1.2.840.10045.4.1": "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.2": "ecdsa-with-SHA256", "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4": "ecdsa-with-SHA512", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
        "1.2.840.10040.4.1": "DSA", "1.2.840.10045.2.1": "EC",
    ]
    static let curves: [String: String] = ["1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
                                          "1.3.132.0.10": "secp256k1"]
    static let keyUsageNames = ["Digital Signature", "Non Repudiation", "Key Encipherment", "Data Encipherment",
                                "Key Agreement", "Certificate Sign", "CRL Sign", "Encipher Only", "Decipher Only"]
    static let ekuNames: [String: String] = [
        "1.3.6.1.5.5.7.3.1": "Server Authentication", "1.3.6.1.5.5.7.3.2": "Client Authentication",
        "1.3.6.1.5.5.7.3.3": "Code Signing", "1.3.6.1.5.5.7.3.4": "Email Protection",
        "1.3.6.1.5.5.7.3.8": "Time Stamping", "1.3.6.1.5.5.7.3.9": "OCSP Signing", "2.5.29.37.0": "Any",
    ]
    static let extensionNames: [String: String] = [
        "2.5.29.32": "Certificate Policies", "2.5.29.30": "Name Constraints", "2.5.29.36": "Policy Constraints",
        "1.3.6.1.5.5.7.1.24": "TLS Feature (OCSP Must-Staple)", "2.5.29.54": "Inhibit Any Policy",
        "1.3.6.1.4.1.311.21.7": "Microsoft Certificate Template", "1.3.6.1.4.1.311.21.10": "Microsoft Application Policies",
    ]
}
