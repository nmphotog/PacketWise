/// Text that came off the network (DNS, NetBIOS, Bonjour, reverse DNS) is attacker-controlled.
/// Before it's shown, strip characters that can disguise it (control characters, bidirectional
/// overrides such as U+202E that make "gpj.exe" read "exe.jpg", zero-width characters) and cap
/// its length so one hostile name can't flood the screen.
public enum UntrustedText {
    public static let maxLength = 255

    public static func display(_ s: String, maxLength: Int = UntrustedText.maxLength) -> String {
        var out = String.UnicodeScalarView()
        for u in s.unicodeScalars where !isHidden(u.value) { out.append(u) }
        let clean = String(out)
        guard clean.count > maxLength else { return clean }
        return String(clean.prefix(maxLength - 1)) + "…"
    }

    static func isHidden(_ v: UInt32) -> Bool {
        v < 0x20 || (0x7F...0x9F).contains(v)        // C0 / DEL / C1 controls
            || (0x200B...0x200F).contains(v)           // zero-width, LRM/RLM
            || (0x202A...0x202E).contains(v)           // bidi embeddings and overrides
            || (0x2060...0x2069).contains(v)           // word joiner, invisible operators, bidi isolates
            || v == 0xFEFF                             // zero-width no-break space
    }
}
