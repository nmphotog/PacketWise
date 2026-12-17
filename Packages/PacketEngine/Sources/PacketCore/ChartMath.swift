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
