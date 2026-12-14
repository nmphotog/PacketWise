/// NetBIOS node status (NBSTAT, RFC 1002 §4.2.18): one unicast UDP query to port 137 that a
/// Windows or Samba host answers with its computer name, workgroup and, from Windows, its MAC.
/// Pure byte work with bounds checks; the socket lives in PacketNet.
public struct NetBIOSName: Sendable, Equatable {
    public let name: String
    public let suffix: UInt8
    public let isGroup: Bool
}

public struct NetBIOSStatus: Sendable, Equatable {
    public let names: [NetBIOSName]
    /// "aa:bb:cc:dd:ee:ff"; nil when absent or all zeros (Samba reports zeros).
    public let mac: String?

    /// The workstation name: first unique name with suffix 0x00.
    public var computerName: String? { names.first { !$0.isGroup && $0.suffix == 0x00 }?.name }
    /// The workgroup or domain: first group name with suffix 0x00.
    public var workgroup: String? { names.first { $0.isGroup && $0.suffix == 0x00 }?.name }
}

public enum NetBIOSCodec {
    public static let port: UInt16 = 137

    /// A node status request for the wildcard name "*".
    public static func nodeStatusRequest(id: UInt16) -> [UInt8] {
        var m: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        m.append(0x20)
        var raw = [UInt8](repeating: 0, count: 16)
        raw[0] = 0x2A                                  // "*", padded with zeros
        for b in raw { m += [0x41 + (b >> 4), 0x41 + (b & 0x0F)] }   // first-level encoding
        m.append(0x00)
        m += [0x00, 0x21, 0x00, 0x01]                  // NBSTAT, IN
        return m
    }

    public static func parse(_ m: [UInt8], expectedID: UInt16? = nil) -> NetBIOSStatus? {
        guard m.count >= 12 else { return nil }
        let id = UInt16(m[0]) << 8 | UInt16(m[1])
        if let expectedID, id != expectedID { return nil }
        let answers = Int(m[6]) << 8 | Int(m[7])
        guard m[2] & 0x80 != 0, answers >= 1 else { return nil }   // must be a response with an answer
        var i = 12
        // Answer name: labels, or a compression pointer.
        while true {
            guard i < m.count else { return nil }
            let len = Int(m[i])
            if len & 0xC0 == 0xC0 { i += 2; break }
            i += 1
            if len == 0 { break }
            i += len
        }
        guard i + 10 <= m.count else { return nil }
        let type = Int(m[i]) << 8 | Int(m[i + 1])
        guard type == 0x21 else { return nil }
        let rdLength = Int(m[i + 8]) << 8 | Int(m[i + 9])
        i += 10
        let end = i + rdLength
        guard end <= m.count, i < end else { return nil }
        let count = Int(m[i]); i += 1
        var names: [NetBIOSName] = []
        for _ in 0..<count {
            guard i + 18 <= end else { return nil }
            let text = String(decoding: m[i..<i + 15], as: UTF8.self)
            let trimmed = UntrustedText.display(String(text.reversed().drop { $0 == " " || $0 == "\0" }.reversed()))
            let flags = UInt16(m[i + 16]) << 8 | UInt16(m[i + 17])
            names.append(NetBIOSName(name: trimmed, suffix: m[i + 15], isGroup: flags & 0x8000 != 0))
            i += 18
        }
        var mac: String?
        if i + 6 <= end {
            let bytes = m[i..<i + 6]
            if bytes.contains(where: { $0 != 0 }) {
                mac = bytes.map { b in
                    let s = String(b, radix: 16)
                    return s.count == 1 ? "0" + s : s
                }.joined(separator: ":")
            }
        }
        return NetBIOSStatus(names: names, mac: mac)
    }
}
