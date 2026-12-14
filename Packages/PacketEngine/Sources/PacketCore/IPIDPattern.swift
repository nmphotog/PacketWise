/// What a host's IPv4 identification values say about it. Patterns hint at the OS (zero, global
/// counter, per-destination counter, random), at several machines behind one address (interleaved
/// counters), and with a global counter, at how much the host sent between our probes.
public enum IPIDPattern: Equatable, Sendable {
    case tooFew                 // fewer than 3 samples
    case zero                   // always 0 (seen on some stacks for don't-fragment packets)
    case constant(UInt16)       // the same non-zero value every time
    case steady(step: Int)      // rises by the same amount every time (e.g. +1: a counter only we're moving)
    case rising(average: Int)   // rises by varying small amounts: a shared counter the host also uses
    case random                 // no pattern

    /// Gaps up to this size, after wrapping at 65536, still count as a rising counter.
    public static let maxStep = 4096

    public static func classify(_ ids: [UInt16]) -> IPIDPattern {
        guard ids.count >= 3 else { return .tooFew }
        if ids.allSatisfy({ $0 == 0 }) { return .zero }
        if ids.allSatisfy({ $0 == ids[0] }) { return .constant(ids[0]) }
        let deltas = zip(ids, ids.dropFirst()).map { Int(UInt16(truncatingIfNeeded: Int($1) - Int($0))) }
        guard deltas.allSatisfy({ $0 > 0 && $0 <= maxStep }) else { return .random }
        if deltas.allSatisfy({ $0 == deltas[0] }) { return .steady(step: deltas[0]) }
        return .rising(average: deltas.reduce(0, +) / deltas.count)
    }

    public var label: String {
        switch self {
        case .tooFew: "—"
        case .zero: "always 0"
        case .constant(let v): "constant \(v)"
        case .steady(let s): "+\(s) each"
        case .rising(let a): "rising ~+\(a)"
        case .random: "random"
        }
    }
}
