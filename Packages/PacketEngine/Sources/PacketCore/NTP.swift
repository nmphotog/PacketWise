/// NTP v4 client packets (RFC 5905), one query, no clock setting: just how far apart two clocks are.
///
/// Times are seconds since 1900-01-01 (NTP's era 0) as Double, so the maths needs no Foundation.
/// Callers convert: NTP seconds = Unix seconds + `NTP.unixOffset`.
public enum NTP {
    public static let unixOffset = 2_208_988_800.0
    public static let port: UInt16 = 123

    /// A 48-byte client request (LI 0, version 4, mode 3) whose transmit timestamp is `t1`.
    /// The server must echo it back as its originate timestamp, which is how a reply is matched to us.
    public static func request(transmit t1: Double) -> [UInt8] {
        var p = [UInt8](repeating: 0, count: 48)
        p[0] = 0b00_100_011
        put(t1, into: &p, at: 40)
        return p
    }

    public struct Reply: Sendable, Equatable {
        public let leap: Int              // 0 none, 1 +1 s, 2 −1 s, 3 unsynchronized
        public let version: Int
        public let stratum: Int
        public let precision: Int         // log2 seconds
        public let rootDelay: Double      // seconds
        public let rootDispersion: Double
        public let referenceID: String    // ASCII source for stratum 0–1, an IPv4 address above
        public let originate: Double      // our t1, echoed
        public let receive: Double        // t2, server clock
        public let transmit: Double       // t3, server clock

        /// "Kiss-o'-Death": stratum 0, the reference ID is a code such as RATE or DENY.
        public var kissCode: String? { stratum == 0 ? referenceID : nil }
    }

    public enum ParseError: Error, Equatable { case short, notServerMode(Int), notOurs, unsynchronized, zeroTransmit }

    /// Parses a reply and checks it answers our request sent at `t1`.
    public static func parse(_ b: [UInt8], sentAt t1: Double) throws -> Reply {
        guard b.count >= 48 else { throw ParseError.short }
        let mode = Int(b[0] & 0x07)
        guard mode == 4 else { throw ParseError.notServerMode(mode) }
        let originate = time(b, 24)
        guard abs(originate - t1) < 1e-6 else { throw ParseError.notOurs }
        let stratum = Int(b[1])
        let refBytes = Array(b[12..<16])
        let ref: String
        if stratum <= 1 {
            ref = String(decoding: refBytes.prefix { $0 != 0 }.filter { $0 >= 0x20 && $0 < 0x7F }, as: UTF8.self)
        } else {
            ref = refBytes.map(String.init).joined(separator: ".")
        }
        let r = Reply(leap: Int(b[0] >> 6), version: Int((b[0] >> 3) & 0x07), stratum: stratum,
                      precision: Int(Int8(bitPattern: b[3])),
                      rootDelay: short(b, 4), rootDispersion: short(b, 8), referenceID: ref,
                      originate: originate, receive: time(b, 32), transmit: time(b, 40))
        if r.kissCode == nil {
            guard r.leap != 3 else { throw ParseError.unsynchronized }
            guard r.transmit != 0 else { throw ParseError.zeroTransmit }
        }
        return r
    }

    /// Offset of the server's clock from ours (positive: the server is ahead), and the round trip less server time.
    public static func measure(_ r: Reply, received t4: Double) -> (offset: Double, delay: Double) {
        let t1 = r.originate, t2 = r.receive, t3 = r.transmit
        return (((t2 - t1) + (t3 - t4)) / 2, (t4 - t1) - (t3 - t2))
    }

    // 64-bit timestamp: 32 bits seconds, 32 bits fraction.
    static func time(_ b: [UInt8], _ i: Int) -> Double {
        Double(be32(b, i)) + Double(be32(b, i + 4)) / 4_294_967_296.0
    }
    // 32-bit short format: 16 bits seconds, 16 bits fraction.
    static func short(_ b: [UInt8], _ i: Int) -> Double { Double(be32(b, i)) / 65_536.0 }
    static func be32(_ b: [UInt8], _ i: Int) -> UInt32 {
        UInt32(b[i]) << 24 | UInt32(b[i + 1]) << 16 | UInt32(b[i + 2]) << 8 | UInt32(b[i + 3])
    }
    static func put(_ t: Double, into p: inout [UInt8], at i: Int) {
        let secs = UInt32(truncatingIfNeeded: UInt64(t))
        let frac = UInt32(truncatingIfNeeded: UInt64((t - t.rounded(.down)) * 4_294_967_296.0))
        for (k, v) in [secs, frac].enumerated() {
            for j in 0..<4 { p[i + k * 4 + j] = UInt8(truncatingIfNeeded: v >> (24 - 8 * UInt32(j))) }
        }
    }
}
