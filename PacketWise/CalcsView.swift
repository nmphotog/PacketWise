import SwiftUI
import PacketCore

// MARK: - Calcs tab: subnet, summarization, VLSM (all offline, all PacketCore)

struct CalcsView: View {
    enum Mode: String, CaseIterable, Identifiable {
        case subnet = "Subnet", summarize = "Summarize", vlsm = "VLSM"
        var id: Self { self }
    }
    @State private var mode: Mode = .subnet

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Picker("Calculator", selection: $mode) {
                        ForEach(Mode.allCases) { Text($0.rawValue).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    switch mode {
                    case .subnet: SubnetCalc()
                    case .summarize: SummarizeCalc()
                    case .vlsm: VLSMCalc()
                    }
                }
                .padding(16)
            }
            .background(Color(.systemGroupedBackground))
            .navigationTitle("Calcs")
            .scrollDismissesKeyboard(.interactively)
        }
    }
}

/// The Subnet tile on the Tools home opens this on its own.
struct SubnetCalcScreen: View {
    var body: some View {
        ScrollView { SubnetCalc().padding(16) }
            .background(Color(.systemGroupedBackground))
            .navigationTitle("Subnet")
            .navigationBarTitleDisplayMode(.inline)
            .scrollDismissesKeyboard(.interactively)
    }
}

// MARK: Subnet

struct SubnetCalc: View {
    @State private var input = "10.1.4.0/22"

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            CalcField(title: "Prefix", text: $input, prompt: "10.1.4.0/22, 192.168.1.7 255.255.255.0, or 2001:db8::/48")
            if input.contains(":") {
                if let p = IPv6Prefix(input) { ipv6(p) } else { invalid }
            } else {
                if let p = IPv4Prefix(input) { ipv4(p) } else { invalid }
            }
        }
    }

    private var invalid: some View {
        Text("Enter an address with /length or a dotted mask.").font(.footnote).foregroundStyle(.secondary)
    }

    private func ipv4(_ p: IPv4Prefix) -> some View {
        CalcCard {
            ResultRow("Network", p.text)
            // /31 (RFC 3021 point-to-point) and /32 (single host) have no broadcast address.
            ResultRow("Broadcast", p.length >= 31 ? (p.length == 31 ? "none (point-to-point)" : "none (host)") : IPv4.string(p.last))
            ResultRow("Usable", "\(IPv4.string(p.usableRange.lowerBound)) – \(IPv4.string(p.usableRange.upperBound))")
            ResultRow("Hosts", p.usableCount.formatted())
            ResultRow("Mask", IPv4.string(p.mask))
            ResultRow("Wildcard", IPv4.string(p.wildcard))
            Divider()
            Text("Binary · network bits highlighted").font(.caption).foregroundStyle(.secondary)
            BinaryBits(value: p.network, networkBits: p.length)
        }
    }

    private func ipv6(_ p: IPv6Prefix) -> some View {
        CalcCard {
            ResultRow("Network", p.text)
            ResultRow("Expanded", IPv6Text.expanded(p.network))
            ResultRow("Last", IPv6Text.compressed(p.last))
            ResultRow("Addresses", p.sizeText)
            if let n = p.subnetCount(at: 56) { ResultRow("/56 subnets", n) }
            if let n = p.subnetCount(at: 64) { ResultRow("/64 subnets", n) }
        }
    }
}

/// 32 bits in dotted octets; network bits in the accent color, host bits dimmed.
struct BinaryBits: View {
    let value: UInt32
    let networkBits: Int

    var body: some View {
        let bits = IPv4Address.binary(value)
        var count = 0
        var net = ""
        var host = ""
        for c in bits {
            if c == "." { (count < networkBits ? (net.append(c)) : host.append(c)); continue }
            if count < networkBits { net.append(c) } else { host.append(c) }
            count += 1
        }
        let n = Text(net).foregroundStyle(.tint)
        let h = Text(host).foregroundStyle(.secondary)
        return Text("\(n)\(h)")
            .font(.system(.footnote, design: .monospaced))
            .textSelection(.enabled)
            .accessibilityLabel("\(networkBits) network bits, \(32 - networkBits) host bits")
    }
}

// MARK: Summarize

struct SummarizeCalc: View {
    @State private var input = "10.1.4.0/24\n10.1.5.0/24\n10.1.7.0/24"

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            CalcEditor(title: "Prefixes, one per line", text: $input)
            result
        }
    }

    private var tokens: [String] {
        input.split(whereSeparator: { $0 == "\n" || $0 == "," || $0 == ";" }).map { String($0) }
            .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    @ViewBuilder private var result: some View {
        let t = tokens
        if t.isEmpty {
            EmptyView()
        } else if t.allSatisfy({ $0.contains(":") }) {
            let ps = t.compactMap(IPv6Prefix.init)
            if ps.count != t.count { bad(t.filter { IPv6Prefix($0) == nil }) }
            else if let s = PrefixMath.summarize(ps) {
                summary(covering: s.covering.text, aggregates: s.aggregates.map(\.text), extra: s.extra.map(\.text), binary: nil)
            }
        } else if t.allSatisfy({ !$0.contains(":") }) {
            let ps = t.compactMap { IPv4Prefix($0) }
            if ps.count != t.count { bad(t.filter { IPv4Prefix($0) == nil }) }
            else if let s = PrefixMath.summarize(ps) {
                summary(covering: s.covering.text, aggregates: s.aggregates.map(\.text), extra: s.extra.map(\.text),
                        binary: (ps, s.covering.length))
            }
        } else {
            Text("That's a mix of IPv4 and IPv6. Summarize one family at a time.")
                .font(.footnote).foregroundStyle(.orange)
        }
    }

    private func bad(_ items: [String]) -> some View {
        Text("Not a prefix: \(items.joined(separator: ", "))").font(.footnote).foregroundStyle(.orange)
    }

    private func summary(covering: String, aggregates: [String], extra: [String], binary: ([IPv4Prefix], Int)?) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            CalcCard {
                Text("Single summary").font(.caption).foregroundStyle(.secondary)
                Text(covering).font(.system(.title3, design: .monospaced).weight(.semibold)).textSelection(.enabled)
                if extra.isEmpty {
                    Label("Exact: covers only what you entered", systemImage: "checkmark.circle")
                        .font(.footnote).foregroundStyle(.green)
                } else {
                    Label("Also covers \(extra.count == 1 ? "a prefix" : "\(extra.count) prefixes") you didn't enter:",
                          systemImage: "exclamationmark.triangle")
                        .font(.footnote).foregroundStyle(.orange)
                    ForEach(extra, id: \.self) { Text($0).font(.system(.footnote, design: .monospaced)) }
                }
            }
            if aggregates.count > 1 || !extra.isEmpty {
                CalcCard {
                    Text("Exact aggregates (\(aggregates.count))").font(.caption).foregroundStyle(.secondary)
                    ForEach(aggregates, id: \.self) { Text($0).font(.system(.body, design: .monospaced)).textSelection(.enabled) }
                }
            }
            if let (ps, len) = binary {
                CalcCard {
                    Text("Common bits: the first \(len) are shared").font(.caption).foregroundStyle(.secondary)
                    ForEach(ps, id: \.self) { p in BinaryBits(value: p.network, networkBits: len) }
                }
            }
        }
    }
}

// MARK: VLSM

struct VLSMCalc: View {
    @State private var parent = "10.20.0.0/24"
    @State private var needsText = "Users 100\nVoice 50\nMgmt 10\nP2P 2"

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            CalcField(title: "Parent block", text: $parent, prompt: "10.20.0.0/24")
            CalcEditor(title: "Subnets: name and hosts, one per line", text: $needsText)
            result
            Text("IPv4. IPv6 subnets are /64 by convention; prefix-delegation planning comes with the IPv6 tools.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private var needs: [PrefixMath.Need]? {
        var out: [PrefixMath.Need] = []
        for line in needsText.split(separator: "\n") {
            let words = line.split(separator: " ").map(String.init)
            guard let last = words.last else { continue }
            guard let hosts = Int(last), hosts >= 0 else { return nil }
            out.append(PrefixMath.Need(name: words.dropLast().joined(separator: " ").isEmpty ? "Subnet \(out.count + 1)" : words.dropLast().joined(separator: " "), hosts: hosts))
        }
        return out
    }

    @ViewBuilder private var result: some View {
        if let p = IPv4Prefix(parent), let n = needs, !n.isEmpty {
            switch Result(catching: { try PrefixMath.vlsm(parent: p, needs: n) }) {
            case .success(let allocations):
                CalcCard {
                    ForEach(allocations, id: \.prefix) { a in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text(a.need.name).font(.subheadline.weight(.semibold))
                                Spacer()
                                Text(a.prefix.text).font(.system(.subheadline, design: .monospaced)).textSelection(.enabled)
                            }
                            Text("\(a.need.hosts) needed · \(a.prefix.usableCount) usable · \(IPv4.string(a.prefix.usableRange.lowerBound))–\(IPv4.string(a.prefix.usableRange.upperBound))")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        if a.prefix != allocations.last?.prefix { Divider() }
                    }
                }
            case .failure(let e):
                if case PrefixMath.VLSMError.doesNotFit(let name) = e {
                    Label("\(name) doesn't fit in \(p.text)", systemImage: "exclamationmark.triangle")
                        .font(.footnote).foregroundStyle(.orange)
                }
            }
        } else {
            Text("Enter an IPv4 parent block and lines like \u{201C}Users 100\u{201D}.").font(.footnote).foregroundStyle(.secondary)
        }
    }
}

// MARK: Shared pieces

struct CalcField: View {
    let title: String
    @Binding var text: String
    let prompt: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.footnote).foregroundStyle(.secondary)
            TextField(prompt, text: $text)
                .font(.system(.body, design: .monospaced))
                .keyboardType(.numbersAndPunctuation)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .padding(.horizontal, 14)
                .frame(minHeight: 48)
                .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
        }
    }
}

struct CalcEditor: View {
    let title: String
    @Binding var text: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.footnote).foregroundStyle(.secondary)
            TextEditor(text: $text)
                .font(.system(.body, design: .monospaced))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .scrollContentBackground(.hidden)
                .padding(8)
                .frame(minHeight: 130)
                .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
        }
    }
}

struct CalcCard<Content: View>: View {
    @ViewBuilder let content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 8) { content }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(16)
            .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 20))
    }
}

struct ResultRow: View {
    let label: String
    let value: String
    init(_ label: String, _ value: String) { self.label = label; self.value = value }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline) {
                Text(label).foregroundStyle(.secondary)
                Spacer(minLength: 12)
                Text(value).font(.system(.body, design: .monospaced)).textSelection(.enabled)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(label).font(.caption).foregroundStyle(.secondary)
                Text(value).font(.system(.body, design: .monospaced)).textSelection(.enabled)
            }
        }
    }
}
