/// A CIDR prefix, generic over address width: `IPv4Prefix` (32 bits) and `IPv6Prefix` (128 bits).
/// All the subnet, summarization and VLSM math lives on this one type.
public struct IPPrefix<Raw: FixedWidthInteger & UnsignedInteger & Sendable>: Hashable, Sendable, Comparable {
    public let network: Raw
    public let length: Int

    public static var width: Int { Raw.bitWidth }

    /// Masks `address` down to its network.
    public init(address: Raw, length: Int) {
        let l = min(max(length, 0), Raw.bitWidth)
        self.length = l
        self.network = address & Self.mask(l)
    }

    public static func mask(_ length: Int) -> Raw {
        length == 0 ? 0 : ~Raw(0) << (Raw.bitWidth - length)
    }

    public var mask: Raw { Self.mask(length) }
    public var last: Raw { network | ~mask }
    public var hostBits: Int { Self.width - length }

    public func contains(_ address: Raw) -> Bool { address & mask == network }
    public func contains(_ other: Self) -> Bool { other.length >= length && contains(other.network) }

    public static func < (a: Self, b: Self) -> Bool {
        a.network != b.network ? a.network < b.network : a.length < b.length
    }
}

public typealias IPv4Prefix = IPPrefix<UInt32>
public typealias IPv6Prefix = IPPrefix<UInt128>

// MARK: - Ranges to CIDR blocks (the core of summarization)

public enum PrefixMath {

    /// The smallest set of aligned prefixes that covers exactly `first...last`.
    public static func blocks<R: FixedWidthInteger & UnsignedInteger & Sendable>(from first: R, to last: R) -> [IPPrefix<R>] {
        var out: [IPPrefix<R>] = []
        var start = first
        while true {
            // Largest block that starts at `start` (alignment) and doesn't pass `last`.
            var hostBits = start == 0 ? R.bitWidth : start.trailingZeroBitCount
            while hostBits > 0 {
                let blockLast = start | (hostBits == R.bitWidth ? ~R(0) : (R(1) << hostBits) - 1)
                if blockLast <= last && blockLast >= start { break }
                hostBits -= 1
            }
            let p = IPPrefix<R>(address: start, length: R.bitWidth - hostBits)
            out.append(p)
            if p.last >= last { break }
            start = p.last + 1
        }
        return out
    }

    /// Merges overlapping and adjacent ranges.
    static func union<R: FixedWidthInteger & UnsignedInteger & Sendable>(_ prefixes: [IPPrefix<R>]) -> [(R, R)] {
        let sorted = prefixes.sorted()
        var ranges: [(R, R)] = []
        for p in sorted {
            if let lastRange = ranges.last,
               p.network <= lastRange.1 || (lastRange.1 != R.max && p.network == lastRange.1 + 1) {
                ranges[ranges.count - 1].1 = max(lastRange.1, p.last)
            } else {
                ranges.append((p.network, p.last))
            }
        }
        return ranges
    }

    public struct Summary<R: FixedWidthInteger & UnsignedInteger & Sendable>: Sendable {
        /// One prefix covering everything given (may cover more than was given).
        public let covering: IPPrefix<R>
        /// The fewest prefixes covering exactly what was given.
        public let aggregates: [IPPrefix<R>]
        /// What `covering` includes that wasn't given: the over-coverage warning.
        public let extra: [IPPrefix<R>]
    }

    public static func summarize<R: FixedWidthInteger & UnsignedInteger & Sendable>(_ prefixes: [IPPrefix<R>]) -> Summary<R>? {
        guard let lo = prefixes.map(\.network).min(), let hi = prefixes.map(\.last).max() else { return nil }
        let diff = lo ^ hi
        let length = diff == 0 ? R.bitWidth : diff.leadingZeroBitCount
        let covering = IPPrefix<R>(address: lo, length: length)

        let ranges = union(prefixes)
        let aggregates = ranges.flatMap { blocks(from: $0.0, to: $0.1) }

        var extra: [IPPrefix<R>] = []
        var cursor = covering.network
        var cursorValid = true
        for (a, b) in ranges {
            if cursorValid && a > cursor { extra += blocks(from: cursor, to: a - 1) }
            if b == R.max { cursorValid = false } else { cursor = b + 1 }
        }
        if cursorValid && cursor <= covering.last && (ranges.last?.1 ?? 0) < covering.last {
            extra += blocks(from: cursor, to: covering.last)
        }
        return Summary(covering: covering, aggregates: aggregates, extra: extra)
    }

    // MARK: VLSM

    public struct Need: Sendable, Equatable {
        public let name: String
        public let hosts: Int
        public init(name: String, hosts: Int) { self.name = name; self.hosts = hosts }
    }

    public struct Allocation<R: FixedWidthInteger & UnsignedInteger & Sendable>: Sendable {
        public let need: Need
        public let prefix: IPPrefix<R>
    }

    public enum VLSMError: Error, Equatable { case doesNotFit(String) }

    /// Largest need first, each block aligned, packed from the start of `parent`.
    /// IPv4 reserves network and broadcast (`reserve: 2`); IPv6 subnets are /64 by convention, so callers pass 0.
    public static func vlsm<R: FixedWidthInteger & UnsignedInteger & Sendable>(parent: IPPrefix<R>, needs: [Need], reserve: Int = 2) throws -> [Allocation<R>] {
        var next = parent.network
        var exhausted = false
        var out: [Allocation<R>] = []
        for need in needs.sorted(by: { $0.hosts > $1.hosts }) {
            let required = max(need.hosts + reserve, 1)
            var hostBits = 0
            while hostBits < R.bitWidth && (1 << min(hostBits, 62)) < required { hostBits += 1 }
            let length = R.bitWidth - hostBits
            guard !exhausted, length >= parent.length else { throw VLSMError.doesNotFit(need.name) }
            // Align the cursor up to the block size.
            let blockMask = IPPrefix<R>.mask(length)
            var start = next & blockMask
            if start < next {
                let step = hostBits == R.bitWidth ? R(0) : R(1) << hostBits
                let (sum, overflow) = start.addingReportingOverflow(step)
                guard !overflow else { throw VLSMError.doesNotFit(need.name) }
                start = sum
            }
            let p = IPPrefix<R>(address: start, length: length)
            guard parent.contains(p) else { throw VLSMError.doesNotFit(need.name) }
            out.append(Allocation(need: need, prefix: p))
            if p.last == R.max || p.last == parent.last { exhausted = true } else { next = p.last + 1 }
        }
        return out
    }
}

// MARK: - IPv4 details

public extension IPPrefix where Raw == UInt32 {
    /// "10.1.4.0/22", "10.1.4.7/22" (host bits are dropped), or "10.1.4.0 255.255.252.0".
    init?(_ text: String) {
        let t = text.trimmedWhitespace
        let parts = t.split(whereSeparator: { $0 == "/" || $0 == " " }).map(String.init)
        guard let first = parts.first, let addr = IPv4Address.parse(first) else { return nil }
        if parts.count == 1 { self.init(address: addr, length: 32); return }
        guard parts.count == 2 else { return nil }
        if let len = Int(parts[1]), (0...32).contains(len) {
            self.init(address: addr, length: len)
        } else if let m = IPv4Address.parse(parts[1]), m.leadingZeroBitCount == 0 || m == 0,
                  (~m).nonzeroBitCount == m.trailingZeroBitCount {
            self.init(address: addr, length: m.nonzeroBitCount)
        } else { return nil }
    }

    var text: String { "\(IPv4.string(network))/\(length)" }
    var wildcard: UInt32 { ~mask }

    /// RFC 3021: a /31 has two usable addresses; a /32 is one host.
    var usableRange: ClosedRange<UInt32> {
        length >= 31 ? network...last : (network + 1)...(last - 1)
    }
    var usableCount: UInt64 { UInt64(usableRange.upperBound - usableRange.lowerBound) + 1 }

    /// Where an address sits in this subnet: its network or broadcast address, or host n of the usable count.
    /// Nil when the address is outside the subnet.
    func position(of address: UInt32) -> SubnetPosition? {
        guard contains(address) else { return nil }
        if length < 31 {
            if address == network { return .network }
            if address == last { return .broadcast }
        }
        return .host(UInt64(address - usableRange.lowerBound) + 1, of: usableCount)
    }

    /// The address as typed, before host bits are dropped: "10.1.4.7/22" gives 10.1.4.7.
    static func typedAddress(_ text: String) -> UInt32? {
        text.trimmedWhitespace.split(whereSeparator: { $0 == "/" || $0 == " " }).first.flatMap { IPv4Address.parse(String($0)) }
    }
}

public enum SubnetPosition: Sendable, Equatable {
    case network, broadcast
    case host(UInt64, of: UInt64)
}

public enum IPv4Address {
    public static func parse(_ text: String) -> UInt32? {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var v: UInt32 = 0
        for p in parts {
            guard !p.isEmpty, p.count <= 3, let n = UInt32(p), n < 256 else { return nil }
            v = v << 8 | n
        }
        return v
    }

    /// 32 bits as four dotted binary octets.
    public static func binary(_ v: UInt32) -> String {
        (0..<4).map { i in
            let octet = (v >> (24 - 8 * UInt32(i))) & 0xFF
            let s = String(octet, radix: 2)
            return String(repeating: "0", count: 8 - s.count) + s
        }.joined(separator: ".")
    }
}

// MARK: - IPv6 details

public enum IPv6Text {
    /// Parses full, compressed ("::") and IPv4-suffixed ("::ffff:192.0.2.1") forms.
    public static func parse(_ text: String) -> UInt128? {
        var t = text.trimmedWhitespace.lowercased()
        if let pct = t.firstIndex(of: "%") { t = String(t[..<pct]) }
        var tailWords: [UInt16] = []
        // An IPv4 tail ("::ffff:192.0.2.1") becomes the last two words.
        if let lastColon = t.lastIndex(of: ":") {
            let suffix = t[t.index(after: lastColon)...]
            if suffix.contains(".") {
                guard let v4 = IPv4Address.parse(String(suffix)) else { return nil }
                tailWords = [UInt16(v4 >> 16), UInt16(v4 & 0xFFFF)]
                var head = String(t[...lastColon])
                if !head.hasSuffix("::") { head.removeLast() }
                t = head
            }
        }
        let halves = t.split(separator: "::", omittingEmptySubsequences: false).map(String.init)
        guard halves.count <= 2 else { return nil }
        func words(_ s: String) -> [UInt16]? {
            if s.isEmpty { return [] }
            var out: [UInt16] = []
            for g in s.split(separator: ":", omittingEmptySubsequences: false) {
                guard !g.isEmpty, g.count <= 4, let w = UInt16(g, radix: 16) else { return nil }
                out.append(w)
            }
            return out
        }
        guard let head = words(halves[0]) else { return nil }
        var all: [UInt16]
        if halves.count == 2 {
            guard let tail = words(halves[1]) else { return nil }
            let fill = 8 - head.count - tail.count - tailWords.count
            guard fill >= 1 else { return nil }
            all = head + Array(repeating: 0, count: fill) + tail + tailWords
        } else {
            all = head + tailWords
        }
        guard all.count == 8 else { return nil }
        return all.reduce(UInt128(0)) { $0 << 16 | UInt128($1) }
    }

    /// RFC 5952: lowercase, leading zeros dropped, longest run (2+) of zero words as "::", leftmost on ties.
    public static func compressed(_ v: UInt128) -> String {
        let w = (0..<8).map { UInt16(truncatingIfNeeded: v >> (112 - 16 * UInt128($0))) }
        var bestStart = -1, bestLen = 0, i = 0
        while i < 8 {
            if w[i] == 0 {
                var j = i
                while j < 8 && w[j] == 0 { j += 1 }
                if j - i > bestLen && j - i >= 2 { bestStart = i; bestLen = j - i }
                i = j
            } else { i += 1 }
        }
        let hex = w.map { String($0, radix: 16) }
        if bestStart < 0 { return hex.joined(separator: ":") }
        let left = hex[0..<bestStart].joined(separator: ":")
        let right = hex[(bestStart + bestLen)...].joined(separator: ":")
        return left + "::" + right
    }

    /// All eight words, four digits each.
    public static func expanded(_ v: UInt128) -> String {
        (0..<8).map { i in
            let s = String(UInt16(truncatingIfNeeded: v >> (112 - 16 * UInt128(i))), radix: 16)
            return String(repeating: "0", count: 4 - s.count) + s
        }.joined(separator: ":")
    }
}

public extension IPPrefix where Raw == UInt128 {
    init?(_ text: String) {
        let parts = text.trimmedWhitespace.split(separator: "/").map(String.init)
        guard let first = parts.first, let addr = IPv6Text.parse(first) else { return nil }
        if parts.count == 1 { self.init(address: addr, length: 128); return }
        guard parts.count == 2, let len = Int(parts[1]), (0...128).contains(len) else { return nil }
        self.init(address: addr, length: len)
    }

    var text: String { "\(IPv6Text.compressed(network))/\(length)" }

    /// 2^(128 - length), as text ("18,446,744,073,709,551,616"); exact up to /0.
    var sizeText: String {
        if hostBits == 128 { return "2^128" }
        let n = UInt128(1) << hostBits
        let digits = Array(String(n))
        var out = ""
        for (i, c) in digits.enumerated() {
            if i > 0 && (digits.count - i) % 3 == 0 { out.append(",") }
            out.append(c)
        }
        return out
    }

    /// Splits into `childLength` subnets, e.g. a /48 into /56s; nil if childLength isn't longer.
    func subnetCount(at childLength: Int) -> String? {
        guard childLength > length, childLength <= 128 else { return nil }
        let bits = childLength - length
        return bits >= 64 ? "2^\(bits)" : String(UInt64(1) << UInt64(bits))
    }
}

extension String {
    /// Leading and trailing spaces and tabs removed (PacketCore stays free of Foundation).
    var trimmedWhitespace: String {
        String(drop(while: { $0 == " " || $0 == "\t" }).reversed().drop(while: { $0 == " " || $0 == "\t" }).reversed())
    }
}
