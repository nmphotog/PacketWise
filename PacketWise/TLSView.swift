import SwiftUI
import UniformTypeIdentifiers
import PacketCore
import PacketNet
import PacketStore

// MARK: - TLS inspector: the `openssl s_client -showcerts host:port` view.

/// The imported client certificate (mTLS). Memory only: gone when PacketWise quits, never written anywhere.
@Observable @MainActor
final class ClientIdentityStore {
    static let shared = ClientIdentityStore()
    var identity: ClientIdentity?
}

@Observable @MainActor
final class TLSModel {
    var target: String
    var serverName = ""
    private(set) var report: TLSReport?
    private(set) var errorText: String?
    private(set) var isRunning = false
    private var task: Task<Void, Never>?

    init(target: String) { self.target = target }

    func run() {
        guard !isRunning else { task?.cancel(); return }
        guard let t = TLSTarget.parse(target) else { errorText = "Type host, host:port or a URL."; return }
        let host = t.host, port = t.port
        errorText = nil
        report = nil
        isRunning = true
        let sni = serverName.trimmingCharacters(in: .whitespaces)
        let client = ClientIdentityStore.shared.identity
        let runID = UUID(), started = Date.now
        task = Task {
            let r = await TLSInspect.run(host: host, port: port, serverName: sni.isEmpty ? nil : sni, client: client, run: runID)
            report = r
            isRunning = false
            await RunRecorder.save(tool: .tls, target: "\(host):\(port)", startedAt: started, runID: runID,
                                   cancelled: r.error == "Stopped", error: r.chain.isEmpty && r.error != "Stopped" ? r.error : nil,
                                   parameters: Payload.TLSParams(host: host, port: port, serverName: sni.isEmpty ? nil : sni,
                                                                 clientCertificate: client?.subject),
                                   output: r)
        }
    }
}

struct TLSView: View {
    @State private var model: TLSModel
    @State private var showOptions = false
    @State private var importing = false
    @State private var pendingFile: Data?
    @State private var password = ""
    @State private var importError: String?
    private var identities = ClientIdentityStore.shared

    init(target: String = "") { _model = State(initialValue: TLSModel(target: target)) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                setup
                if let e = model.errorText {
                    Text(e).font(.footnote).foregroundStyle(.orange).frame(maxWidth: .infinity, alignment: .leading)
                        .card()
                }
                if model.isRunning { ProgressView().frame(maxWidth: .infinity) }
                if let r = model.report { TLSResultView(report: r) }
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("TLS")
        .siteChip()
        .navigationBarTitleDisplayMode(.inline)
        .scrollDismissesKeyboard(.interactively)
        .safeAreaInset(edge: .bottom) {
            ActionButton(title: model.isRunning ? "Stop" : "Inspect", isStop: model.isRunning,
                         disabled: !model.isRunning && model.target.trimmingCharacters(in: .whitespaces).isEmpty,
                         action: model.run)
        }
        .keyboardDone()
        .fileImporter(isPresented: $importing, allowedContentTypes: [.pkcs12]) { result in
            guard case .success(let url) = result else { return }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            // A .p12 is a few KB; anything this big isn't one, and needn't be read into memory to find out.
            guard ((try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0) <= 1_048_576 else {
                importError = "That file is over 1 MB, which is too big for a .p12."
                return
            }
            pendingFile = try? Data(contentsOf: url)
            password = ""
        }
        .alert("Certificate password", isPresented: Binding(get: { pendingFile != nil }, set: { if !$0 { pendingFile = nil } })) {
            SecureField("Password", text: $password)
            Button("Import") { importPending() }
            Button("Cancel", role: .cancel) { pendingFile = nil; password = "" }
        } message: {
            Text("The certificate and its key stay in memory until PacketWise quits. Nothing is saved.")
        }
    }

    private func importPending() {
        guard let data = pendingFile else { return }
        do {
            identities.identity = try ClientIdentity.importPKCS12(data, password: password)
            importError = nil
        } catch {
            importError = error.description
        }
        password = ""
        pendingFile = nil
    }

    private var setup: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Text("Server").font(.footnote).foregroundStyle(.secondary)
                TextField("host:443", text: $model.target)
                    .clearButton($model.target)
                    .font(.system(.body, design: .monospaced))
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.go)
                    .onSubmit { model.run() }
            }
            .padding(.horizontal, 14)
            .frame(minHeight: 48)
            .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))

            DisclosureGroup(isExpanded: $showOptions) {
                VStack(alignment: .leading, spacing: 12) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Server name (SNI)").font(.footnote).foregroundStyle(.secondary)
                        TextField("same as the host", text: $model.serverName)
                            .clearButton($model.serverName)
                            .font(.system(.footnote, design: .monospaced))
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .padding(10)
                            .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 10))
                        Text("For a server reached by IP address that hosts several names.").font(.caption).foregroundStyle(.secondary)
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Client certificate (mTLS)").font(.footnote).foregroundStyle(.secondary)
                        if let id = identities.identity {
                            HStack {
                                Label(id.subject, systemImage: "person.badge.key").font(.footnote)
                                Spacer()
                                Button("Remove", role: .destructive) { identities.identity = nil }.font(.footnote)
                            }
                        } else {
                            Button { importing = true } label: { Label("Import a .p12 file…", systemImage: "square.and.arrow.down") }
                                .font(.footnote)
                        }
                        if let e = importError { Text(e).font(.caption).foregroundStyle(.orange) }
                        Text("Offered only if the server asks. Kept in memory until PacketWise quits; never saved.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                .padding(.top, 8)
            } label: {
                let head = Text("Options").fontWeight(.semibold).foregroundStyle(.tint)
                let parts = [model.serverName.isEmpty ? nil : "SNI \(model.serverName)", identities.identity == nil ? nil : "client certificate"]
                    .compactMap { $0 }
                let rest = Text(parts.isEmpty ? "handshake only, nothing sent after" : parts.joined(separator: " · ")).foregroundStyle(.secondary)
                return Text("\(head)  \(rest)").font(.footnote)
            }
        }
        .card()
    }
}

/// Connection, trust and every certificate. Used live and in History.
struct TLSResultView: View {
    let report: TLSReport
    @State private var copied: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            connection
            if !report.chain.isEmpty {
                HStack {
                    Text("CHAIN SENT BY THE SERVER · \(report.chain.count)").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                    Spacer()
                    copyButton("Copy all PEM", report.chainPEM)
                    ShareLink(item: report.chainPEM, preview: SharePreview("\(report.host) chain.pem")) {
                        Image(systemName: "square.and.arrow.up")
                    }
                    .font(.footnote)
                }
                .padding(.horizontal, 4)
                ForEach(Array(report.chain.enumerated()), id: \.offset) { i, c in certificate(c, index: i) }
            }
        }
    }

    private var connection: some View {
        card(nil) {
            Text(verbatim: "\(report.host):\(report.port)").font(.title3.monospaced().weight(.semibold))
            if let e = report.error { Text(e).font(.footnote).foregroundStyle(.orange) }
            if report.version != nil {
                Label(report.trusted ? "Trusted" : (report.trustProblem ?? "Not trusted"),
                      systemImage: report.trusted ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                    .font(.footnote.weight(.semibold)).foregroundStyle(report.trusted ? .green : .orange)
            }
            row("Version", report.version.map { $0 + (report.deprecatedVersion ? " (deprecated)" : "") }, warn: report.deprecatedVersion)
            row("Cipher", report.cipher)
            if let a = report.alpn { row("ALPN", a) }
            row("Address", report.remoteAddress)
            if let sni = report.serverName { row("SNI", sni) }
            if let ms = report.handshakeMs { row("Handshake", String(format: "%.0f ms", ms)) }
            if report.builtChainLength > report.chain.count {
                Text("iOS added \(report.builtChainLength - report.chain.count) certificate(s) from its own store to finish the chain.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if report.clientCertificateRequested {
                VStack(alignment: .leading, spacing: 2) {
                    Text(report.clientCertificateSent.map { "The server asked for a client certificate; sent \($0)." }
                         ?? "The server asked for a client certificate; none was sent.")
                        .font(.footnote)
                    ForEach(report.acceptableIssuers, id: \.self) { Text(verbatim: "· \($0)").font(.caption.monospaced()).foregroundStyle(.secondary) }
                }
            }
        }
    }

    private func role(_ c: TLSCertificate, _ i: Int) -> String {
        if c.summary?.selfIssued == true { return i == 0 ? "Leaf · self-signed" : "Root · self-signed" }
        return i == 0 ? "Leaf" : "Intermediate"
    }

    private func certificate(_ c: TLSCertificate, index i: Int) -> some View {
        card(role(c, i)) {
            if let s = c.summary {
                Text(verbatim: s.subjectCommonName ?? s.subject).font(.headline).textSelection(.enabled)
                validity(s)
                row("Subject", s.subject)
                row("Issuer", s.issuer)
                if !s.subjectAltNames.isEmpty { names(s.subjectAltNames) }
                row("Key", s.publicKey)
                let weakSig = ["sha1", "md5"].contains { s.signatureAlgorithm.lowercased().contains($0) }
                row("Signature", s.signatureAlgorithm, warn: weakSig)
                row("Serial", s.serial)
                if !s.keyUsage.isEmpty { row("Key usage", s.keyUsage.joined(separator: ", ")) }
                if !s.extendedKeyUsage.isEmpty { row("Ext. usage", s.extendedKeyUsage.joined(separator: ", ")) }
                if let ca = s.isCA { row("CA", ca ? "Yes" + (s.pathLength.map { ", path length \($0)" } ?? "") : "No") }
                if !s.ocsp.isEmpty { row("OCSP", s.ocsp.joined(separator: "\n")) }
                if !s.caIssuers.isEmpty { row("CA Issuers", s.caIssuers.joined(separator: "\n")) }
                if !s.crl.isEmpty { row("CRL", s.crl.joined(separator: "\n")) }
                if s.hasSCTs { row("CT", "Signed certificate timestamps present") }
                if !s.otherExtensions.isEmpty { row("Other", s.otherExtensions.joined(separator: ", ")) }
            } else {
                Text("Couldn't decode this certificate: \(c.decodeProblem ?? "unknown problem"). The PEM below is exactly what was sent.")
                    .font(.footnote).foregroundStyle(.orange)
            }
            row("SHA-256", c.sha256, mono: true)
            row("SHA-1", c.sha1, mono: true)
            DisclosureGroup("PEM") {
                Text(verbatim: c.pem).font(.caption2.monospaced()).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
            }
            .font(.footnote)
            copyButton("Copy PEM", c.pem, id: "pem\(i)")
        }
    }

    private func validity(_ s: X509Summary) -> some View {
        let now = Date.now.timeIntervalSince1970
        let after = Date(timeIntervalSince1970: TimeInterval(s.notAfter))
        let before = Date(timeIntervalSince1970: TimeInterval(s.notBefore))
        let days = Int((TimeInterval(s.notAfter) - now) / 86_400)
        let (text, color): (String, Color) =
            TimeInterval(s.notBefore) > now ? ("Not valid until \(before.formatted(date: .abbreviated, time: .shortened))", .orange)
            : days < 0 ? ("Expired \(-days) day\(days == -1 ? "" : "s") ago", .red)
            : ("Expires in \(days) day\(days == 1 ? "" : "s")", days < 30 ? .orange : .green)
        return VStack(alignment: .leading, spacing: 2) {
            Text(text).font(.footnote.weight(.semibold)).foregroundStyle(color)
            Text("\(before.formatted(date: .abbreviated, time: .omitted)) to \(after.formatted(date: .abbreviated, time: .omitted))")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder private func names(_ all: [String]) -> some View {
        if all.count <= 8 {
            row("Names", all.joined(separator: "\n"), mono: true)
        } else {
            DisclosureGroup("Names (\(all.count))") {
                Text(verbatim: all.joined(separator: "\n")).font(.caption.monospaced()).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .font(.footnote)
        }
    }

    private func row(_ label: String, _ value: String?, warn: Bool = false, mono: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label).font(.footnote).foregroundStyle(.secondary).frame(width: 84, alignment: .leading)
            Text(verbatim: value ?? "—").font(mono ? .caption.monospaced() : .footnote)
                .foregroundStyle(warn ? .orange : .primary).textSelection(.enabled)
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)   // VoiceOver reads "Issuer, …" as one item
    }

    private func copyButton(_ title: String, _ text: String, id: String? = nil) -> some View {
        let key = id ?? title
        return Button {
            UIPasteboard.general.string = text
            copied = key
        } label: {
            Label(copied == key ? "Copied" : title, systemImage: copied == key ? "checkmark" : "doc.on.doc")
        }
        .font(.footnote)
    }

    private func card<C: View>(_ title: String?, @ViewBuilder _ content: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if let title { Text(title.uppercased()).font(.caption.weight(.semibold)).foregroundStyle(.secondary) }
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }
}

// MARK: - Saved runs

extension SavedRunKind {
    static let tls = SavedRunKind(
        kind: .tls, tool: .tls,
        summary: { run, data in
            guard let r = try? JSONDecoder().decode(TLSReport.self, from: data) else { return nil }
            guard let v = r.version else { return r.chain.isEmpty ? r.error : "handshake failed" }
            var parts = [v, r.trusted ? "trusted" : "not trusted"]
            if let leaf = r.chain.first?.summary {
                let days = Int((TimeInterval(leaf.notAfter) - run.startedAt.timeIntervalSince1970) / 86_400)
                parts.append(days < 0 ? "expired" : "expires in \(days) days")
            }
            return parts.joined(separator: " · ")
        },
        detail: { _, data in
            (try? JSONDecoder().decode(TLSReport.self, from: data)).map { TLSResultView(report: $0).runDetailSection() }
        },
        tables: [CSVTable(name: "tls_certificates", columns: ExportColumns.tlsCertificates) { id, _, data in
            guard let r = try? JSONDecoder().decode(TLSReport.self, from: data) else { return [] }
            return r.chain.enumerated().map { i, c in
                let s = c.summary
                return [id, r.host, "\(r.port)", r.version ?? "", r.cipher ?? "", r.trusted ? "yes" : "no", "\(i)",
                        s?.subject ?? "", s?.issuer ?? "",
                        s.map { Exporter.iso(Date(timeIntervalSince1970: TimeInterval($0.notBefore))) } ?? "",
                        s.map { Exporter.iso(Date(timeIntervalSince1970: TimeInterval($0.notAfter))) } ?? "",
                        s?.publicKey ?? "", s?.signatureAlgorithm ?? "", c.sha256, s?.subjectAltNames.joined(separator: " ") ?? ""]
            }
        }])
}
