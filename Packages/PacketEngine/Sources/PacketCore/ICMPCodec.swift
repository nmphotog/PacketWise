/// ICMPv4 echo packets: building requests and reading whatever comes back (RFC 792).
/// Pure byte work, no sockets, so it's tested on macOS.
public enum ICMPCodec {

    public struct Message: Sendable, Equatable {
        public var type: UInt8
        public var code: UInt8
        public var identifier: UInt16
        public var sequence: UInt16
        /// TTL from the IPv4 header, when the datagram includes one (Darwin's ICMP datagram sockets do).
        public var ipTTL: Int?
        /// Identification field from the IPv4 header (bytes 4–5, network order), when present.
        public var ipID: UInt16?
        /// For errors (3 unreachable, 11 time exceeded): the sequence of the echo request that caused it.
        public var embeddedSequence: UInt16?
        /// For errors: the quoted datagram's protocol (1 ICMP, 6 TCP, 17 UDP), destination address
        /// and, for TCP and UDP, its ports. Traceroute matches UDP and TCP probes on these.
        public var embeddedProtocol: UInt8? = nil
        public var embeddedDestination: UInt32? = nil
        public var embeddedSourcePort: UInt16? = nil
        public var embeddedDestinationPort: UInt16? = nil
    }

    public static let echoReply: UInt8 = 0
    public static let unreachable: UInt8 = 3
    public static let echoRequest: UInt8 = 8
    public static let timeExceeded: UInt8 = 11

    /// Internet checksum: one's-complement sum of 16-bit words.
    public static func checksum<C: Collection>(_ bytes: C) -> UInt16 where C.Element == UInt8 {
        var sum: UInt32 = 0
        var iterator = bytes.makeIterator()
        while let hi = iterator.next() {
            let lo = iterator.next() ?? 0
            sum += UInt32(hi) << 8 | UInt32(lo)
        }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        return ~UInt16(sum)
    }

    /// An echo request with `payloadSize` bytes of payload, starting with the marker "PW".
    public static func makeEchoRequest(identifier: UInt16, sequence: UInt16, payloadSize: Int) -> [UInt8] {
        var p: [UInt8] = [echoRequest, 0, 0, 0,
                          UInt8(identifier >> 8), UInt8(identifier & 0xFF),
                          UInt8(sequence >> 8), UInt8(sequence & 0xFF)]
        let size = max(0, payloadSize)
        p += (0..<size).map { i -> UInt8 in
            switch i {
            case 0: return 0x50   // P
            case 1: return 0x57   // W
            default: return UInt8(truncatingIfNeeded: i)
            }
        }
        let ck = checksum(p)
        p[2] = UInt8(ck >> 8); p[3] = UInt8(ck & 0xFF)
        return p
    }

    /// Reads a received datagram, with or without a leading IPv4 header.
    public static func parse(_ datagram: [UInt8]) -> Message? {
        var icmp = datagram[...]
        var ttl: Int?
        var ipID: UInt16?
        if let first = datagram.first, first >> 4 == 4 {
            let ihl = Int(first & 0x0F) * 4
            guard ihl >= 20, datagram.count >= ihl + 8 else { return nil }
            ttl = Int(datagram[8])
            ipID = UInt16(datagram[4]) << 8 | UInt16(datagram[5])
            icmp = datagram[ihl...]
        }
        guard icmp.count >= 8 else { return nil }
        let b = Array(icmp)
        var m = Message(type: b[0], code: b[1],
                        identifier: UInt16(b[4]) << 8 | UInt16(b[5]),
                        sequence: UInt16(b[6]) << 8 | UInt16(b[7]),
                        ipTTL: ttl, ipID: ipID, embeddedSequence: nil)
        if m.type == unreachable || m.type == timeExceeded {
            // After the 8-byte header: the original IPv4 header, then the first 8 bytes of our echo request.
            let inner = b.dropFirst(8)
            if let v = inner.first, v >> 4 == 4 {
                let ihl = Int(v & 0x0F) * 4
                let header = Array(inner)
                if header.count >= 20 {
                    m.embeddedProtocol = header[9]
                    m.embeddedDestination = UInt32(header[16]) << 24 | UInt32(header[17]) << 16 | UInt32(header[18]) << 8 | UInt32(header[19])
                }
                let echo = Array(inner.dropFirst(ihl))
                if echo.count >= 4, m.embeddedProtocol == 6 || m.embeddedProtocol == 17 {
                    m.embeddedSourcePort = UInt16(echo[0]) << 8 | UInt16(echo[1])
                    m.embeddedDestinationPort = UInt16(echo[2]) << 8 | UInt16(echo[3])
                }
                if echo.count >= 8 && echo[0] == echoRequest {
                    m.embeddedSequence = UInt16(echo[6]) << 8 | UInt16(echo[7])
                }
            }
        }
        return m
    }
}

/// Running ping statistics. Jitter is the mean absolute difference between consecutive replies.
public struct PingStats: Sendable, Equatable {
    public private(set) var sent = 0
    public private(set) var received = 0
    public private(set) var minMs: Double?
    public private(set) var maxMs: Double?
    private var sumMs = 0.0
    private var lastMs: Double?
    private var deltaSum = 0.0
    private var deltaCount = 0

    public init() {}

    /// `rttMs` nil means no reply.
    public mutating func record(_ rttMs: Double?) {
        sent += 1
        guard let r = rttMs else { return }
        received += 1
        minMs = min(minMs ?? r, r)
        maxMs = max(maxMs ?? r, r)
        sumMs += r
        if let last = lastMs { deltaSum += abs(r - last); deltaCount += 1 }
        lastMs = r
    }

    public var avgMs: Double? { received > 0 ? sumMs / Double(received) : nil }
    public var jitterMs: Double? { deltaCount > 0 ? deltaSum / Double(deltaCount) : nil }
    public var lossPercent: Double { sent == 0 ? 0 : Double(sent - received) / Double(sent) * 100 }
}
