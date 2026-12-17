import SwiftUI
import UniformTypeIdentifiers
import PacketCore
import PacketNet
import PacketStore

// MARK: - HTTP (curl-style requests). One request per tap.

@Observable @MainActor
final class HTTPModel {
    var urlText: String
    var method = "GET"
    var headersText = ""
    var bodyText = ""
    var followRedirects = false
    var ignoreCertificateErrors = false
    private(set) var report: HTTPReport?
    private(set) var errorText: String?
    private(set) var isRunning = false
    private var task: Task<Void, Never>?

    init(url: String) { urlText = url }

    var parsedHeaders: HTTPHeaderText.Parsed { HTTPHeaderText.parse(headersText) }

    func run() {
        guard !isRunning else { task?.cancel(); return }
        errorText = nil
        let url: URL
        do { url = try HTTPTarget.url(from: urlText) } catch { errorText = error.description; return }
        let parsed = parsedHeaders
        guard parsed.problems.isEmpty else { errorText = parsed.problems.joined(separator: "\n"); return }

        var o = HTTPOptions()
        o.method = method
        o.headers = parsed.headers
        o.body = HTTPMethod.takesBody(method) ? Data(bodyText.utf8) : Data()
        o.followRedirects = followRedirects
        o.ignoreCertificateErrors = ignoreCertificateErrors
        report = nil
        isRunning = true
        let runID = UUID(), started = Date.now
        task = Task {
            let r = await HTTPClient.run(url, options: o, run: runID)
            report = r
            isRunning = false
            // History keeps no secrets: sensitive header values and the request body are reduced to their size.
            let params = Payload.HTTPParams(url: url.absoluteString, method: o.method, headers: o.headers.map(\.redacted),
                                            bodyBytes: o.body.count, followRedirects: o.followRedirects,
                                            ignoreCertificateErrors: o.ignoreCertificateErrors)
            await RunRecorder.save(tool: .http, target: url.host() ?? url.absoluteString, startedAt: started, runID: runID,
                                   cancelled: r.error == "Stopped", error: r.status == nil && r.error != "Stopped" ? r.error : nil,
                                   parameters: params, output: r.redacted)
        }
    }
}

struct HTTPView: View {
    @State private var model: HTTPModel
    @State private var showOptions = false

    init(url: String = "") { _model = State(initialValue: HTTPModel(url: url)) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                request
                if let e = model.errorText {
                    Text(e).font(.footnote).foregroundStyle(.orange).frame(maxWidth: .infinity, alignment: .leading)
                        .card()
                }
                if model.isRunning { ProgressView().frame(maxWidth: .infinity) }
                if let r = model.report { HTTPResultView(report: r) }
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("HTTP")
        .siteChip()
        .navigationBarTitleDisplayMode(.inline)
        .scrollDismissesKeyboard(.interactively)
        .safeAreaInset(edge: .bottom) {
            ActionButton(title: model.isRunning ? "Stop" : "Send", isStop: model.isRunning,
                         disabled: !model.isRunning && model.urlText.trimmingCharacters(in: .whitespaces).isEmpty,
                         action: model.run)
        }
        .keyboardDone()
    }

    private var request: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Menu {
                    Picker("Method", selection: $model.method) {
                        ForEach(HTTPMethod.all, id: \.self) { Text($0) }
                    }
                } label: {
                    Text(model.method).font(.subheadline.monospaced().weight(.semibold))
                        .padding(.horizontal, 10).frame(minHeight: 48)
                        .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
                }
                TextField("https://host/path", text: $model.urlText)
                    .clearButton($model.urlText)
                    .font(.system(.body, design: .monospaced))
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.send)
                    .onSubmit { model.run() }
                    .padding(.horizontal, 12)
                    .frame(minHeight: 48)
                    .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
            }

            DisclosureGroup(isExpanded: $showOptions) {
                VStack(alignment: .leading, spacing: 12) {
                    Toggle("Follow redirects", isOn: $model.followRedirects)
                    VStack(alignment: .leading, spacing: 4) {
                        Toggle("Ignore certificate errors", isOn: $model.ignoreCertificateErrors).tint(.orange)
                        Text("For gear with self-signed certificates. This request only, and it's logged as insecure.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Text("Headers, one per line").font(.footnote).foregroundStyle(.secondary)
                    TextField("Accept: application/json", text: $model.headersText, axis: .vertical)
                        .lineLimit(2...8)
                        .clearButtonCorner($model.headersText)
                        .font(.system(.footnote, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .padding(10)
                        .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 10))
                    if HTTPMethod.takesBody(model.method) {
                        Text("Body").font(.footnote).foregroundStyle(.secondary)
                        TextField("{ }", text: $model.bodyText, axis: .vertical)
                            .lineLimit(3...10)
                            .clearButtonCorner($model.bodyText)
                            .font(.system(.footnote, design: .monospaced))
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .padding(10)
                            .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 10))
                    }
                    Text("Authorization, Cookie and other secret headers are sent but never saved to History; neither is the body.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                .font(.subheadline)
                .padding(.top, 8)
            } label: {
                let head = Text("Options").fontWeight(.semibold).foregroundStyle(.tint)
                var parts = [model.followRedirects ? "follow redirects" : "no redirects"]
                let n = model.parsedHeaders.headers.count
                if n > 0 { parts.append("\(n) header\(n == 1 ? "" : "s")") }
                let rest = Text(parts.joined(separator: " · ")).foregroundStyle(.secondary)
                let insecure = Text(model.ignoreCertificateErrors ? " · -k" : "").foregroundStyle(.orange)
                return Text("\(head)  \(rest)\(insecure)").font(.footnote)
            }
        }
        .card()
    }
}

/// Status, timing, redirects, TLS, headers and body. Used live and in History.
struct HTTPResultView: View {
    let report: HTTPReport
    @State private var copied: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            status
            if let t = report.timing { timing(t) }
            if !report.redirects.isEmpty { redirects }
            if let t = report.tls { tls(t) }
            if !report.headers.isEmpty { headers }
            if report.bodyBytes > 0 { bodyCard }
        }
    }

    private var statusColor: Color {
        guard let s = report.status else { return .orange }
        switch s { case 200..<300: return .green; case 300..<400: return .blue; case 400..<500: return .orange; default: return .red }
    }

    private var status: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let s = report.status {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(verbatim: String(s)).font(.title2.monospaced().weight(.semibold)).foregroundStyle(statusColor)
                    Text(report.reason ?? "").font(.title3.weight(.semibold))
                }
            } else {
                Text("No response").font(.title3.weight(.semibold))
            }
            if let e = report.error { Text(e).font(.footnote).foregroundStyle(.orange) }
            if report.tls?.errorsIgnored == true {
                Label("Certificate errors ignored: this response came over an untrusted connection.", systemImage: "exclamationmark.triangle.fill")
                    .font(.footnote).foregroundStyle(.orange)
            }
            let facts = [report.protocolName, report.remoteAddress,
                         report.bodyBytes > 0 ? report.bodyBytes.formatted(.byteCount(style: .file)) : nil,
                         report.timing.map { String(format: "%.0f ms", $0.totalMs) }].compactMap { $0 }
            if !facts.isEmpty { Text(facts.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary) }
            Text(verbatim: "\(report.method) \(report.finalURL ?? report.url)").font(.caption.monospaced()).foregroundStyle(.secondary)
                .textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }

    private struct Phase { let name: String; let ms: Double; let offset: Double; let color: Color }

    private func timing(_ t: HTTPReport.Timing) -> some View {
        let raw: [(String, Double?, Color)] = [("DNS", t.dnsMs, .purple), ("Connect", t.connectMs, .blue), ("TLS", t.tlsMs, .teal),
                                               ("Waiting", t.waitMs, .yellow), ("Download", t.downloadMs, .green)]
        var phases: [Phase] = []
        var start = 0.0
        for (name, value, color) in raw {
            guard let v = value else { continue }
            phases.append(Phase(name: name, ms: v, offset: start, color: color))
            start += v
        }
        let total = max(t.totalMs, start, 1)
        return card("Timing") {
            ForEach(phases, id: \.name) { p in
                HStack(spacing: 8) {
                    Text(p.name).font(.caption).foregroundStyle(.secondary).frame(width: 66, alignment: .leading)
                    GeometryReader { g in
                        RoundedRectangle(cornerRadius: 3).fill(p.color)
                            .frame(width: max(2, g.size.width * p.ms / total))
                            .offset(x: g.size.width * p.offset / total)
                    }
                    .frame(height: 10)
                    .accessibilityHidden(true)   // the bar is drawn; the words beside it say the same
                    Text(String(format: "%.0f ms", p.ms)).font(.caption.monospaced()).frame(width: 64, alignment: .trailing)
                }
                .accessibilityElement(children: .combine)
            }
            HStack {
                Text("Total").font(.caption.weight(.semibold))
                Spacer()
                Text(String(format: "%.0f ms", t.totalMs)).font(.caption.monospaced().weight(.semibold))
            }
            if t.dnsMs == nil && t.connectMs == nil {
                Text("The connection was reused, so there was no lookup or handshake to time.").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private var redirects: some View {
        card("Redirects") {
            ForEach(Array(report.redirects.enumerated()), id: \.offset) { _, h in
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: "\(h.status) \(HTTPStatus.reason(h.status) ?? "")").font(.caption.weight(.semibold))
                    Text(verbatim: "→ \(h.location)").font(.caption.monospaced()).textSelection(.enabled)
                }
            }
            if report.status.map({ (300..<400).contains($0) }) == true {
                Text("Not followed. Turn on Follow redirects to go on.").font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func tls(_ t: HTTPReport.TLS) -> some View {
        card("TLS") {
            row("Version", t.version.map { $0 + (t.deprecatedVersion ? " (deprecated)" : "") }, warn: t.deprecatedVersion)
            row("Cipher", t.cipher)
            row("Trust", t.trusted ? "Trusted" : (t.trustProblem ?? "Not trusted"), warn: !t.trusted)
            if let u = URL(string: report.finalURL ?? report.url), let host = u.host() {
                let target = host.contains(":") ? "[\(host)]:\(u.port ?? 443)" : "\(host):\(u.port ?? 443)"
                NavigationLink { TLSView(target: target) } label: { Text("Inspect TLS ›") }.font(.footnote)
            }
            if !t.chain.isEmpty {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Chain").font(.footnote).foregroundStyle(.secondary)
                    ForEach(Array(t.chain.enumerated()), id: \.offset) { i, name in
                        Text(verbatim: String(repeating: "  ", count: i) + name).font(.caption.monospaced())
                    }
                }
            }
        }
    }

    private var headers: some View {
        card("Response headers") {
            ForEach(Array(report.headers.enumerated()), id: \.offset) { _, h in
                let name = Text(verbatim: h.name + ":").foregroundStyle(.secondary)
                Text("\(name) \(Text(verbatim: h.value))")
                    .font(.caption.monospaced()).textSelection(.enabled)
            }
            copyButton("Copy headers", report.headers.map { "\($0.name): \($0.value)" }.joined(separator: "\n"))
        }
    }

    private var bodyCard: some View {
        card("Body") {
            let size = report.bodyBytes.formatted(.byteCount(style: .file))
            Text([report.contentType, report.bodyTruncated ? "first \(size), stopped there" : size].compactMap { $0 }.joined(separator: " · "))
                .font(.caption).foregroundStyle(.secondary)
            if let p = report.preview {
                Text(verbatim: p).font(.caption.monospaced()).lineLimit(400).textSelection(.enabled)
                copyButton("Copy body", p)
            } else {
                Text("Not text, so not shown.").font(.caption).foregroundStyle(.secondary)
            }
            if let h = report.bodySHA256 {
                Text(verbatim: "SHA-256 \(h)").font(.caption2.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
            }
        }
    }

    private func row(_ label: String, _ value: String?, warn: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label).font(.footnote).foregroundStyle(.secondary).frame(width: 66, alignment: .leading)
            Text(verbatim: value ?? "—").font(.footnote).foregroundStyle(warn ? .orange : .primary).textSelection(.enabled)
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)
    }

    private func copyButton(_ title: String, _ text: String) -> some View {
        Button {
            // Headers and bodies can carry tokens: this device only, gone after 10 minutes.
            UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: text]],
                                          options: [.localOnly: true, .expirationDate: Date.now.addingTimeInterval(600)])
            copied = title
        } label: {
            Label(copied == title ? "Copied" : title, systemImage: copied == title ? "checkmark" : "doc.on.doc")
        }
        .font(.footnote)
    }

    private func card<C: View>(_ title: String, @ViewBuilder _ content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title.uppercased()).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }
}

// MARK: - Saved runs

extension SavedRunKind {
    static let http = SavedRunKind(
        kind: .http, tool: .http,
        summary: { _, data in
            guard let r = try? JSONDecoder().decode(HTTPReport.self, from: data) else { return nil }
            guard let s = r.status else { return r.error }
            return ["\(s) \(r.reason ?? "")", r.timing.map { String(format: "%.0f ms", $0.totalMs) },
                    r.tls?.errorsIgnored == true ? "insecure" : nil].compactMap { $0 }.joined(separator: " · ")
        },
        detail: { _, data in
            (try? JSONDecoder().decode(HTTPReport.self, from: data)).map { HTTPResultView(report: $0).runDetailSection() }
        },
        tables: [CSVTable(name: "http", columns: ExportColumns.http) { id, _, data in
            guard let r = try? JSONDecoder().decode(HTTPReport.self, from: data) else { return [] }
            return [[id, r.method, r.url, r.finalURL ?? "", CSVNum.of(r.status), r.reason ?? "", r.protocolName ?? "", r.remoteAddress ?? "",
                     CSVNum.of(r.timing?.totalMs), "\(r.bodyBytes)", r.bodySHA256 ?? "", r.tls?.version ?? "",
                     r.tls.map { $0.trusted ? "yes" : "no" } ?? "", r.tls?.errorsIgnored == true ? "yes" : "", r.error ?? ""]]
        }])
}
