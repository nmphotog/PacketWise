/// Bonjour service types PacketWise browses for, what to call them, and what they say about a
/// device. iOS only lets an app browse types it lists in Info.plist (NSBonjourServices), so this
/// list and that one must match; a test checks it.
public enum BonjourCatalog {
    public struct Entry: Sendable, Equatable {
        public let type: String
        public let label: String
        /// SF Symbol for a device offering this service; nil when it says nothing about the device.
        public let symbol: String?
        /// Higher wins when a device offers several services.
        public let rank: Int
    }

    public static let entries: [Entry] = [
        Entry(type: "_ipp._tcp", label: "Printer (IPP)", symbol: "printer", rank: 90),
        Entry(type: "_ipps._tcp", label: "Printer (IPPS)", symbol: "printer", rank: 90),
        Entry(type: "_printer._tcp", label: "Printer (LPD)", symbol: "printer", rank: 90),
        Entry(type: "_pdl-datastream._tcp", label: "Printer (9100)", symbol: "printer", rank: 90),
        Entry(type: "_uscan._tcp", label: "Scanner", symbol: "scanner", rank: 85),
        Entry(type: "_googlecast._tcp", label: "Chromecast", symbol: "tv", rank: 80),
        Entry(type: "_airplay._tcp", label: "AirPlay", symbol: "airplayvideo", rank: 70),
        Entry(type: "_raop._tcp", label: "AirPlay audio", symbol: "hifispeaker", rank: 60),
        Entry(type: "_spotify-connect._tcp", label: "Spotify Connect", symbol: "hifispeaker", rank: 55),
        Entry(type: "_sonos._tcp", label: "Sonos", symbol: "hifispeaker", rank: 75),
        Entry(type: "_hap._tcp", label: "HomeKit", symbol: "homekit", rank: 65),
        Entry(type: "_matter._tcp", label: "Matter", symbol: "homekit", rank: 64),
        Entry(type: "_smb._tcp", label: "SMB", symbol: "externaldrive.connected.to.line.below", rank: 40),
        Entry(type: "_afpovertcp._tcp", label: "AFP", symbol: "externaldrive.connected.to.line.below", rank: 40),
        Entry(type: "_nfs._tcp", label: "NFS", symbol: "externaldrive.connected.to.line.below", rank: 40),
        Entry(type: "_ssh._tcp", label: "SSH", symbol: nil, rank: 10),
        Entry(type: "_sftp-ssh._tcp", label: "SFTP", symbol: nil, rank: 10),
        Entry(type: "_rfb._tcp", label: "Screen sharing (VNC)", symbol: "desktopcomputer", rank: 30),
        Entry(type: "_http._tcp", label: "Web", symbol: nil, rank: 5),
        Entry(type: "_https._tcp", label: "Web (HTTPS)", symbol: nil, rank: 5),
        Entry(type: "_workstation._tcp", label: "Workstation", symbol: "desktopcomputer", rank: 20),
        Entry(type: "_device-info._tcp", label: "Device info", symbol: nil, rank: 0),
        Entry(type: "_companion-link._tcp", label: "Apple device", symbol: "applelogo", rank: 50),
        Entry(type: "_apple-mobdev2._tcp", label: "Apple mobile device", symbol: "iphone", rank: 52),
    ]

    public static var types: [String] { entries.map(\.type) }

    public static func entry(for type: String) -> Entry? {
        let t = type.hasSuffix(".") ? String(type.dropLast()) : type
        return entries.first { $0.type == t }
    }

    /// Labels for these service types, with same-kind ones merged:
    /// "Printer (IPP)", "Printer (IPPS)", "Printer (9100)" → "Printer (IPP, IPPS, 9100)".
    public static func labels(for types: [String]) -> [String] {
        var order: [String] = []
        var variants: [String: [String]] = [:]
        for label in types.compactMap({ entry(for: $0)?.label }) {
            var family = label, variant: String?
            if label.hasSuffix(")"), let open = label.lastIndex(of: "(") {
                family = String(label[..<open]).trimmedWhitespace
                variant = String(label[label.index(after: open)..<label.index(before: label.endIndex)])
            }
            if variants[family] == nil { order.append(family); variants[family] = [] }
            if let variant, !(variants[family]!.contains(variant)) { variants[family]!.append(variant) }
        }
        return order.map { f in
            let v = variants[f] ?? []
            return v.isEmpty ? f : "\(f) (\(v.joined(separator: ", ")))"
        }
    }

    /// The best symbol for a device offering these service types, if any of them says.
    public static func symbol(for types: [String]) -> String? {
        types.compactMap(entry(for:)).filter { $0.symbol != nil }.max { $0.rank < $1.rank }?.symbol
    }
}
