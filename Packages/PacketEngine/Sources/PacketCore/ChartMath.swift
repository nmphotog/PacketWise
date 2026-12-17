/// The small sums behind PacketWise's charts, kept here so they can be tested without a screen.

/// Where a clock offset sits on a line centred on this phone: 0 is far behind, 0.5 in step, 1 far ahead.
/// Log scale, so a few milliseconds and several seconds both fit; anything past `maxMs` sits at the end.
public enum OffsetScale {
    public static func position(_ ms: Double, maxMs: Double = 10_000) -> Double {
        let v = min(log10(1 + abs(ms)) / log10(1 + maxMs), 1)
        return 0.5 + (ms < 0 ? -v : v) / 2
    }

    // PacketCore has no Foundation; log10 by hand from the natural log.
    static func log10(_ x: Double) -> Double { ln(x) / 2.302585092994046 }

    static func ln(_ x: Double) -> Double {
        guard x > 0 else { return 0 }
        // Reduce to m in [1, 2) × 2^k, then the atanh series, which converges fast there.
        var m = x, k = 0.0
        while m >= 2 { m /= 2; k += 1 }
        while m < 1 { m *= 2; k -= 1 }
        let y = (m - 1) / (m + 1), y2 = y * y
        var term = y, sum = 0.0, n = 1.0
        while abs(term / n) > 1e-15 { sum += term / n; term *= y2; n += 2 }
        return 2 * sum + k * 0.6931471805599453
    }
}

/// Whether resolvers asked the same question gave the same answer. Each answer is its records' data,
/// order ignored; nil means the query failed. The largest group that more than one resolver shares
/// agrees; everyone else differs. With no such group (every answer different), all differ.
public enum AnswerAgreement: String, Sendable, Equatable {
    case agree, differs, failed

    public static func classify(_ answers: [[String]?]) -> [AnswerAgreement] {
        let keys = answers.map { $0.map { $0.sorted().joined(separator: "\n") } }
        var counts: [String: Int] = [:]
        for k in keys.compactMap({ $0 }) { counts[k, default: 0] += 1 }
        let top = counts.values.max() ?? 0
        let leaders = counts.filter { $0.value == top }.map(\.key)
        let agreed: String? = counts.count == 1 ? counts.keys.first : (top > 1 && leaders.count == 1 ? leaders[0] : nil)
        return keys.map { k in
            guard let k else { return .failed }
            return k == agreed ? .agree : .differs
        }
    }
}

/// Latency along a trace: each hop's median round trip, and the biggest step up between answering hops.
public enum HopLatency {
    public struct Jump: Sendable, Equatable {
        public let from: Int        // last answering hop before the step
        public let to: Int          // hop where the delay appears
        public let deltaMs: Double
        /// Every later answering hop stays up too. When it doesn't, the "jump" is one router that
        /// answers traceroute slowly, not a slow link.
        public let persists: Bool
    }

    public static func median(_ v: [Double]) -> Double? {
        guard !v.isEmpty else { return nil }
        let s = v.sorted()
        return s.count % 2 == 1 ? s[s.count / 2] : (s[s.count / 2 - 1] + s[s.count / 2]) / 2
    }

    /// `hops` in order: (hop number, median ms or nil for no answer). Steps under `minimumMs` don't count.
    public static func biggestJump(_ hops: [(hop: Int, ms: Double?)], minimumMs: Double = 10) -> Jump? {
        let answered = hops.compactMap { h in h.ms.map { (h.hop, $0) } }
        guard answered.count >= 2 else { return nil }
        var best: (Int, Int, Double, Int)?          // from, to, delta, index of `to`
        for i in 1..<answered.count {
            let d = answered[i].1 - answered[i - 1].1
            if d >= minimumMs, d > (best?.2 ?? 0) { best = (answered[i - 1].0, answered[i].0, d, i) }
        }
        guard let (from, to, d, i) = best else { return nil }
        let before = answered[i - 1].1
        let persists = answered[(i + 1)...].allSatisfy { $0.1 >= before + d / 2 }
        return Jump(from: from, to: to, deltaMs: d, persists: persists)
    }
}

/// The Discover subnet map: which /24 blocks to draw, and what each address in them is.
public enum SubnetMap {
    public enum Cell: Sendable, Equatable {
        case outside     // not part of what the scan covered
        case reserved    // the subnet's network or broadcast address
        case free        // scanned, nothing answered
        case used        // something answered
        case gateway
        case me
    }

    /// The /24 blocks a scan covers, lowest first: one to four for a /24–/22, one for anything else.
    public static func blocks(_ i: NetworkInterface) -> [UInt32] {
        guard i.prefixLength >= 22, i.prefixLength <= 24 else { return [i.address & 0xFFFF_FF00] }
        return stride(from: i.network, through: i.broadcast, by: 256).map { $0 }
    }

    public static func cell(_ a: UInt32, in i: NetworkInterface, used: Set<UInt32>, gateway: UInt32?) -> Cell {
        if a == i.address { return .me }
        if i.prefixLength < 31, a == i.network || a == i.broadcast { return .reserved }
        guard let r = scanned(i), r.contains(a) else { return .outside }
        if a == gateway { return .gateway }
        return used.contains(a) ? .used : .free
    }

    /// The range `scanTargets` covers, without building the array (the map asks for every cell).
    static func scanned(_ i: NetworkInterface) -> ClosedRange<UInt32>? {
        guard i.prefixLength < 31 else { return nil }
        if i.prefixLength < 22 { let b = i.address & 0xFFFF_FF00; return (b + 1)...(b + 254) }
        return (i.network &+ 1)...(i.broadcast &- 1)
    }

    /// The longest run of free addresses in one /24 block, as (first, last), for picking a static address.
    public static func longestFreeRun(block: UInt32, in i: NetworkInterface, used: Set<UInt32>, gateway: UInt32?) -> (UInt32, UInt32)? {
        var best: (UInt32, UInt32)?
        var start: UInt32?
        for a in block...(block + 255) {
            if cell(a, in: i, used: used, gateway: gateway) == .free {
                if start == nil { start = a }
                if let s = start, (best.map { $0.1 - $0.0 } ?? 0) < a - s || best == nil { best = (s, a) }
            } else {
                start = nil
            }
        }
        return best
    }
}
