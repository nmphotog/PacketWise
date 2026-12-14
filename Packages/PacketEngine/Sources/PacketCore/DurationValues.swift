/// One place for turning a `Duration` into the numbers the tools show and the socket calls take.
extension Duration {
    /// Milliseconds as a fraction, for round-trip times.
    public var inMilliseconds: Double { Double(components.seconds) * 1000 + Double(components.attoseconds) / 1e15 }
    /// Seconds as a fraction, for elapsed times and dispatch deadlines.
    public var inSeconds: Double { Double(components.seconds) + Double(components.attoseconds) / 1e18 }
    /// Whole milliseconds for poll(2): never negative, at most Int32.max.
    public var pollMilliseconds: Int32 {
        let ms = components.seconds * 1000 + components.attoseconds / 1_000_000_000_000_000
        return Int32(clamping: max(0, ms))
    }
}
