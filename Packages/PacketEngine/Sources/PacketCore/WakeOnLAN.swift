/// Wake-on-LAN magic packets: six 0xFF bytes, then the target's MAC address sixteen times (102 bytes).
public enum WakeOnLAN {
    public static let packetBytes = 102

    /// Reads a MAC address typed any of the usual ways: 3c:52:82:1a:9f:04, 3C-52-82-1A-9F-04,
    /// 3c52.821a.9f04 (Cisco) or 3c52821a9f04. Nil for anything else.
    public static func parseMAC(_ text: String) -> [UInt8]? {
        let t = text.filter { $0 != " " }
        let hex = t.filter { $0 != ":" && $0 != "-" && $0 != "." }
        guard hex.count == 12, hex.allSatisfy(\.isHexDigit) else { return nil }
        // Separators, if any, must sit where one of the three formats puts them.
        let seps = Set(t.filter { !$0.isHexDigit })
        if !seps.isEmpty {
            guard seps.count == 1 else { return nil }
            let groups = t.split(separator: seps.first!, omittingEmptySubsequences: false)
            let sizes = groups.map(\.count)
            guard sizes == [2, 2, 2, 2, 2, 2] || (seps.first == "." && sizes == [4, 4, 4]) else { return nil }
        }
        var out: [UInt8] = []
        var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 2)
            out.append(UInt8(hex[i..<j], radix: 16)!)
            i = j
        }
        // A group (multicast) address can't be a network card's own.
        guard out[0] & 1 == 0, out != [UInt8](repeating: 0, count: 6) else { return nil }
        return out
    }

    public static func text(_ mac: [UInt8]) -> String {
        mac.map { b in let s = String(b, radix: 16, uppercase: true); return s.count == 1 ? "0" + s : s }.joined(separator: ":")
    }

    public static func magicPacket(_ mac: [UInt8]) -> [UInt8] {
        precondition(mac.count == 6)
        return [UInt8](repeating: 0xFF, count: 6) + (0..<16).flatMap { _ in mac }
    }
}
