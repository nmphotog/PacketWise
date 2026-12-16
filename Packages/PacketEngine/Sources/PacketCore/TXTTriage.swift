/// Sorts a name's TXT records so the ones that matter stay visible and the token pile folds away.
///
/// SPF (`v=spf1`) and DMARC (`v=DMARC1`) are pinned: shown in full, always. Everything else is
/// grouped by its key, the text before the first `=` (as in `stripe-verification=…`). A key that
/// appears once is shown in full; a key that repeats folds into one "key · N" line.
public enum TXTTriage {
    public enum Pinned: String, Sendable { case spf = "SPF", dmarc = "DMARC" }

    public struct Group: Sendable, Equatable {
        public let key: String
        public let values: [String]
    }

    public struct Result: Sendable, Equatable {
        public var pinned: [(kind: Pinned, value: String)] = []
        public var groups: [Group] = []

        public static func == (a: Result, b: Result) -> Bool {
            a.groups == b.groups && a.pinned.map(\.kind) == b.pinned.map(\.kind) && a.pinned.map(\.value) == b.pinned.map(\.value)
        }
    }

    /// The key a record groups under, or "Other" when it has no short `key=` prefix.
    public static func key(_ text: String) -> String {
        guard let eq = text.firstIndex(of: "=") else { return "Other" }
        let k = text[..<eq]
        guard !k.isEmpty, k.count <= 40, !k.contains(" ") else { return "Other" }
        return String(k)
    }

    public static func pinnedKind(_ text: String) -> Pinned? {
        let t = text.lowercased()
        if t.hasPrefix("v=spf1") { return .spf }
        if t.hasPrefix("v=dmarc1") { return .dmarc }
        return nil
    }

    /// `texts` are whole records: a record's character-strings already joined.
    public static func triage(_ texts: [String]) -> Result {
        var r = Result()
        var order: [String] = []
        var byKey: [String: [String]] = [:]
        for t in texts {
            if let p = pinnedKind(t) { r.pinned.append((p, t)); continue }
            let k = key(t)
            if byKey[k] == nil { order.append(k) }
            byKey[k, default: []].append(t)
        }
        r.groups = order.map { Group(key: $0, values: byKey[$0]!) }
        return r
    }

    /// When a name's TXT answer is SPF and nothing else, the records people look for (DMARC, ACME,
    /// DKIM, site verification) usually sit on underscore names under it. Returns those names to try,
    /// or nil when the hint doesn't apply (other TXT records present, or the name is itself an underscore name).
    public static func underscoreHints(name: String, texts: [String]) -> [String]? {
        guard !texts.isEmpty, texts.allSatisfy({ pinnedKind($0) == .spf }) else { return nil }
        let n = name.hasSuffix(".") ? String(name.dropLast()) : name
        guard !n.isEmpty, !n.hasPrefix("_") else { return nil }
        return ["_dmarc", "_acme-challenge", "default._domainkey"].map { "\($0).\(n)" }
    }

    /// GitHub Pages' domain check: `_github-pages-challenge-<owner>.<name>`, nil when the owner isn't a GitHub name.
    public static func githubChallenge(owner: String, name: String) -> String? {
        let o = String(owner.drop { $0 == " " }.reversed().drop { $0 == " " }.reversed())
        guard !o.isEmpty, o.count <= 39, o.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }),
              !o.hasPrefix("-") else { return nil }
        let n = name.hasSuffix(".") ? String(name.dropLast()) : name
        return "_github-pages-challenge-\(o).\(n)"
    }
}
