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
