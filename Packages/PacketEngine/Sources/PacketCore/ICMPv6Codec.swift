/// ICMPv6 echo packets (RFC 4443): building requests and reading what comes back.
/// An ICMPv6 datagram socket delivers the ICMPv6 message alone (no IPv6 header), and the kernel
/// fills in the checksum, because it covers a pseudo-header only the kernel knows.
public enum ICMPv6Codec {
    public static let unreachable: UInt8 = 1
    public static let packetTooBig: UInt8 = 2
    public static let timeExceeded: UInt8 = 3
    public static let echoRequest: UInt8 = 128
    public static let echoReply: UInt8 = 129
    static let nextHeaderICMPv6: UInt8 = 58

    public struct Message: Sendable, Equatable {
        public var type: UInt8
        public var code: UInt8
        public var identifier: UInt16
        public var sequence: UInt16
        /// For errors: the quoted echo request's sequence and destination.
        public var embeddedSequence: UInt16? = nil
        public var embeddedDestination: UInt128? = nil
        /// For Packet Too Big: the MTU of the link that refused it.
        public var mtu: UInt32? = nil

        public var isError: Bool { type == ICMPv6Codec.unreachable || type == ICMPv6Codec.packetTooBig || type == ICMPv6Codec.timeExceeded }
    }

    /// Same payload as the IPv4 request ("PW" then a counter), checksum left as zero for the kernel.
    public static func makeEchoRequest(identifier: UInt16, sequence: UInt16, payloadSize: Int) -> [UInt8] {
        var p = ICMPCodec.makeEchoRequest(identifier: identifier, sequence: sequence, payloadSize: payloadSize)
        p[0] = echoRequest
        p[2] = 0; p[3] = 0
        return p
    }

    public static func parse(_ b: [UInt8]) -> Message? {
        guard b.count >= 8 else { return nil }
        var m = Message(type: b[0], code: b[1],
                        identifier: UInt16(b[4]) << 8 | UInt16(b[5]),
                        sequence: UInt16(b[6]) << 8 | UInt16(b[7]))
        guard m.isError else { return m }
        if m.type == packetTooBig {
            m.mtu = UInt32(b[4]) << 24 | UInt32(b[5]) << 16 | UInt32(b[6]) << 8 | UInt32(b[7])
        }
        // After the 8-byte header: as much of the offending packet as fits, IPv6 header (40 bytes) first.
        let inner = Array(b.dropFirst(8))
        guard inner.count >= 40, inner[0] >> 4 == 6 else { return m }
        m.embeddedDestination = inner[24..<40].reduce(UInt128(0)) { $0 << 8 | UInt128($1) }
        let echo = inner.dropFirst(40)
        if inner[6] == nextHeaderICMPv6, echo.count >= 8, echo[echo.startIndex] == echoRequest {
            let s = echo.startIndex
            m.embeddedSequence = UInt16(echo[s + 6]) << 8 | UInt16(echo[s + 7])
        }
        return m
    }
}
