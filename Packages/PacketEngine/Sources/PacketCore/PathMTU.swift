/// Finds the largest ICMP echo payload that crosses a path with Don't Fragment set, by halving.
///
/// Payload + 28 (IPv4 20 + ICMP 8) is the path MTU. The search tries the largest size first, because
/// most paths carry 1500, then halves between the largest size known to cross and the smallest known not to.
public struct PathMTUSearch: Sendable, Equatable {
    public static let headerBytes = 28
    public static let maxPayload = 1472                 // 1500 on the wire

    public enum Outcome: String, Sendable, Equatable {
        case crossed            // an echo reply came back
        case refused            // "fragmentation needed" from a router, or too big for this phone's own link
        case vanished           // no answer at all, even on a retry
    }

    /// Largest payload known to cross. The finder confirms 0 before searching.
    public private(set) var fits = 0
    /// Smallest payload known not to cross.
    public private(set) var fails: Int
    public private(set) var refusedLoudly = false
    public private(set) var vanished = false
    public private(set) var probes = 0
    private var triedLargest = false

    public init(maxPayload: Int = PathMTUSearch.maxPayload) { fails = maxPayload + 1 }

    /// The next payload to try, or nil when the search is done.
    public var next: Int? {
        guard fails - fits > 1 else { return nil }
        return triedLargest ? (fits + fails) / 2 : fails - 1
    }

    public mutating func record(_ payload: Int, _ outcome: Outcome) {
        triedLargest = true
        probes += 1
        switch outcome {
        case .crossed: fits = max(fits, payload)
        case .refused: fails = min(fails, payload); refusedLoudly = true
        case .vanished: fails = min(fails, payload); vanished = true
        }
    }

    public var isDone: Bool { next == nil }
    public var mtu: Int { fits + Self.headerBytes }
    /// The largest size crossed, so nothing in this range was refused.
    public var fullSize: Bool { fails > Self.maxPayload }
    /// Too-big packets were dropped silently, never refused: path MTU discovery can't work across this path.
    public var blackHole: Bool { vanished && !refusedLoudly }
}
