import Testing
@testable import PacketCore

@Test func untrustedTextStripsDisguises() {
    #expect(UntrustedText.display("evil\u{202E}gpj.exe") == "evilgpj.exe")
    #expect(UntrustedText.display("printer\u{0}\u{7}\u{1B}[31m") == "printer[31m")
    #expect(UntrustedText.display("a\u{200B}b\u{FEFF}c\u{2066}d") == "abcd")
    #expect(UntrustedText.display("Café · Ünïcode ok") == "Café · Ünïcode ok")
    let long = UntrustedText.display(String(repeating: "x", count: 5000))
    #expect(long.count == UntrustedText.maxLength && long.hasSuffix("…"))
}

/// Deterministic generator so a failure can be replayed.
struct SplitMix64: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

/// Every parser that reads bytes off the network gets hostile input: pure noise, and valid
/// packets with random bytes flipped, cut short or stretched. Passing means no crash or hang
/// (Swift traps on an out-of-bounds read, which would fail the run).
@Test func parsersSurviveHostileBytes() throws {
    var rng = SplitMix64(state: 0x5EED_2026_1214)
    let seeds: [[UInt8]] = [
        try DNSCodec.query(name: "example.com", type: DNSType.mx.rawValue, id: 1),
        NetBIOSCodec.nodeStatusRequest(id: 7),
        ICMPCodec.makeEchoRequest(identifier: 1, sequence: 2, payloadSize: 32),
        [0x45, 0, 0, 56, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 11, 0, 0, 0, 0, 0, 0, 0,
         0x45, 0, 0, 28, 0, 0, 0, 0, 1, 17, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1, 0xC3, 0x50, 0x82, 0xA0, 0, 8, 0, 0],
    ]
    for round in 0..<20_000 {
        var bytes: [UInt8]
        if round % 4 == 0 {
            bytes = (0..<Int.random(in: 0...600, using: &rng)).map { _ in UInt8.random(in: 0...255, using: &rng) }
        } else {
            bytes = seeds[round % seeds.count]
            for _ in 0..<Int.random(in: 1...8, using: &rng) where !bytes.isEmpty {
                bytes[Int.random(in: 0..<bytes.count, using: &rng)] = UInt8.random(in: 0...255, using: &rng)
            }
            if Bool.random(using: &rng) { bytes = Array(bytes.prefix(Int.random(in: 0...bytes.count, using: &rng))) }
            if Bool.random(using: &rng) { bytes += (0..<Int.random(in: 0...64, using: &rng)).map { _ in UInt8.random(in: 0...255, using: &rng) } }
        }
        bytes[safe: 2] = bytes[safe: 2].map { $0 | (round % 2 == 0 ? 0x80 : 0) }   // half look like responses
        _ = try? DNSCodec.parse(bytes)
        _ = NetBIOSCodec.parse(bytes)
        _ = ICMPCodec.parse(bytes)
    }
    // Text inputs: prefixes, addresses, port lists.
    let alphabet = Array("0123456789abcdef.:/-, %xX\u{202E}")
    for _ in 0..<5_000 {
        let s = String((0..<Int.random(in: 0...48, using: &rng)).map { _ in alphabet.randomElement(using: &rng)! })
        _ = IPv4Prefix(s); _ = IPv6Prefix(s); _ = IPv6Text.parse(s); _ = IPv4Address.parse(s)
        _ = try? PortList.parse(s)
        _ = DNSCodec.reverseName(for: s)
    }
}

private extension Array where Element == UInt8 {
    subscript(safe i: Int) -> UInt8? {
        get { indices.contains(i) ? self[i] : nil }
        set { if let v = newValue, indices.contains(i) { self[i] = v } }
    }
}
