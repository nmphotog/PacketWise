import Foundation
import Network
import Security
import CryptoKit
import PacketCore

// The `openssl s_client -showcerts host:port` view: handshake, look at what the server sent, hang up.
// No application data is ever sent. The chain is kept even when it doesn't validate; trust is
// reported on its own line.

public struct TLSCertificate: Codable, Sendable, Equatable {
    public var summary: X509Summary?
    public var decodeProblem: String?
    public var pem: String
    public var sha256: String
    public var sha1: String
    public var bytes: Int
}

public struct TLSReport: Codable, Sendable, Equatable {
    public var host: String
    public var port: UInt16
    public var serverName: String?           // SNI sent, if any
    public var remoteAddress: String?
    public var version: String?
    public var deprecatedVersion: Bool
    public var cipher: String?
    public var alpn: String?                 // none offered today (pure s_client behavior); kept for later
    public var handshakeMs: Double?
    public var trusted: Bool
    public var trustProblem: String?
    public var builtChainLength: Int         // what iOS assembled; can exceed what the server sent
    public var chain: [TLSCertificate]       // as the server sent it, leaf first
    public var clientCertificateRequested: Bool
    public var acceptableIssuers: [String]   // CA names the server will accept for a client certificate
    public var clientCertificateSent: String?
    public var error: String?

    /// Every certificate as PEM, leaf first, the way `-showcerts` prints them.
    public var chainPEM: String { chain.map(\.pem).joined(separator: "\n") }
}

/// A client identity the user imported, held in memory only. A final class so it passes as one reference.
public final class ClientIdentity: @unchecked Sendable {
    public let identity: SecIdentity
    public let subject: String
    public init(_ identity: SecIdentity) {
        self.identity = identity
        var cert: SecCertificate?
        SecIdentityCopyCertificate(identity, &cert)
        subject = cert.flatMap { SecCertificateCopySubjectSummary($0) as String? } ?? "client certificate"
    }

    public enum ImportError: Error, CustomStringConvertible {
        case wrongPassword, noIdentity, failed(OSStatus)
        public var description: String {
            switch self {
            case .wrongPassword: "Wrong password for that file."
            case .noIdentity: "That file has no certificate with a private key."
            case .failed(let s): "Couldn't read that file (\(s))."
            }
        }
    }

    /// A .p12 / .pfx file and its password. Nothing is written to the keychain.
    public static func importPKCS12(_ data: Data, password: String) throws(ImportError) -> ClientIdentity {
        var items: CFArray?
        // Memory only: on macOS (and so a Mac Catalyst build) SecPKCS12Import otherwise adds the identity to the keychain.
        let options: [String: Any] = [kSecImportExportPassphrase as String: password, kSecImportToMemoryOnly as String: true]
        let status = SecPKCS12Import(data as CFData, options as CFDictionary, &items)
        guard status == errSecSuccess else { throw status == errSecAuthFailed ? .wrongPassword : .failed(status) }
        guard let first = (items as? [[String: Any]])?.first, let raw = first[kSecImportItemIdentity as String] else { throw .noIdentity }
        return ClientIdentity(raw as! SecIdentity)
    }
}

public enum TLSTarget {
    /// "host", "host:port", "[v6]:port" or a URL; the port defaults to 443.
    public static func parse(_ text: String) -> (host: String, port: UInt16)? {
        var t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.contains("://"), let u = URLComponents(string: t), let h = u.host, !h.isEmpty {
            return (h, UInt16(u.port ?? (u.scheme?.lowercased() == "http" ? 80 : 443)))
        }
        if let slash = t.firstIndex(of: "/") { t = String(t[..<slash]) }
        guard !t.isEmpty else { return nil }
        if t.hasPrefix("[") {
            guard let close = t.firstIndex(of: "]") else { return nil }
            let host = String(t[t.index(after: t.startIndex)..<close])
            let rest = t[t.index(after: close)...]
            if rest.isEmpty { return (host, 443) }
            guard rest.hasPrefix(":"), let p = UInt16(rest.dropFirst()), p > 0 else { return nil }
            return (host, p)
        }
        let colons = t.filter { $0 == ":" }.count
        if colons == 1, let i = t.lastIndex(of: ":") {
            guard let p = UInt16(t[t.index(after: i)...]), p > 0 else { return nil }
            let h = String(t[..<i])
            return h.isEmpty ? nil : (h, p)
        }
        return (t, 443)   // a bare name, or an IPv6 address without brackets
    }
}

public enum TLSInspect {
    static let maxChain = 10

    public static func run(host: String, port: UInt16, serverName: String? = nil, client: ClientIdentity? = nil,
                           timeout: Duration = .seconds(10), run: UUID = UUID()) async -> TLSReport {
        let sni = serverName?.isEmpty == false ? serverName : (PacketCore.IPv4Address.parse(host) == nil && !host.contains(":") ? host : nil)
        let note = "TLS handshake" + (sni.map { " · SNI \($0)" } ?? "") + (client != nil ? " · client certificate offered" : "")
        let probe = TLSProbe(host: host, port: port, sni: sni, client: client, timeout: timeout)
        do {
            try await Courier.shared.send(ActivityEntry(proto: .tls, destination: host, port: port, note: note), run: run) {
                await probe.perform()
            }
        } catch {
            probe.stop()
        }
        return probe.report()
    }
}

/// The handshake. NWConnection callbacks arrive on `queue`; all state is behind the lock.
final class TLSProbe: @unchecked Sendable {
    let host: String, port: UInt16, sni: String?, client: ClientIdentity?, timeout: Duration
    private let queue = DispatchQueue(label: "PacketWise.tls")
    private let lock = NSLock()
    private var connection: NWConnection?
    private var sent: [Data] = []
    private var trusted = false
    private var trustProblem: String?
    private var built = 0
    private var asked = false
    private var issuers: [String] = []
    private var version: String?, deprecated = false, cipher: String?, alpn: String?, remote: String?
    private var handshakeMs: Double?
    private var error: String?
    private var continuation: CheckedContinuation<Void, Never>?
    private var finished = false

    init(host: String, port: UInt16, sni: String?, client: ClientIdentity?, timeout: Duration) {
        self.host = host; self.port = port; self.sni = sni; self.client = client; self.timeout = timeout
    }

    func perform() async {
        let tls = NWProtocolTLS.Options()
        let sec = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(sec, tls_protocol_version_t(rawValue: 0x0301)!)   // old gear still gets inspected (and flagged)
        if let sni { sec_protocol_options_set_tls_server_name(sec, sni) }
        sec_protocol_options_set_verify_block(sec, { [weak self] metadata, trust, complete in
            self?.verify(metadata, trust)
            complete(true)   // inspection only: nothing is sent after the handshake
        }, queue)
        sec_protocol_options_set_challenge_block(sec, { [weak self] metadata, complete in
            guard let self else { complete(nil); return }
            self.challenged(metadata)
            complete(self.client.flatMap { sec_identity_create($0.identity) })
        }, queue)
        let tcp = NWProtocolTCP.Options()
        tcp.connectionTimeout = Int(timeout.components.seconds)
        let params = NWParameters(tls: tls, tcp: tcp)
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { finish(error: "Bad port"); return }
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        let start = ContinuousClock.now
        conn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                let ms = (ContinuousClock.now - start).inMilliseconds
                self.lock.withLock { self.handshakeMs = ms }
                self.readMetadata(conn)
                self.finish(error: nil)
            case .failed(let e): self.finish(error: Self.describe(e))
            case .waiting(let e): self.finish(error: Self.describe(e))
            default: break
            }
        }
        lock.withLock { connection = conn }
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            lock.withLock { continuation = c }
            conn.start(queue: queue)
            queue.asyncAfter(deadline: .now() + .seconds(Int(timeout.components.seconds))) { [weak self] in
                self?.finish(error: "No handshake within \(Int(self?.timeout.components.seconds ?? 0)) s.")
            }
        }
    }

    func stop() { finish(error: "Stopped") }

    private func finish(error e: String?) {
        let c: CheckedContinuation<Void, Never>? = lock.withLock {
            guard !finished else { return nil }
            finished = true
            if let e, error == nil { error = e }
            connection?.cancel()
            defer { continuation = nil }
            return continuation
        }
        c?.resume()
    }

    private func verify(_ metadata: sec_protocol_metadata_t, _ trust: sec_trust_t) {
        var certs: [Data] = []
        sec_protocol_metadata_access_peer_certificate_chain(metadata) { cert in
            if certs.count < TLSInspect.maxChain { certs.append(SecCertificateCopyData(sec_certificate_copy_ref(cert).takeRetainedValue()) as Data) }
        }
        let t = sec_trust_copy_ref(trust).takeRetainedValue()
        SecTrustSetPolicies(t, SecPolicyCreateSSL(true, (sni ?? host) as CFString))
        var cfError: CFError?
        let ok = SecTrustEvaluateWithError(t, &cfError)
        let chainCount = (SecTrustCopyCertificateChain(t) as? [SecCertificate])?.count ?? 0
        if certs.isEmpty {   // fall back to the evaluated chain
            certs = ((SecTrustCopyCertificateChain(t) as? [SecCertificate]) ?? []).prefix(TLSInspect.maxChain).map { SecCertificateCopyData($0) as Data }
        }
        lock.withLock {
            sent = certs
            trusted = ok
            trustProblem = cfError.map { UntrustedText.display(($0 as Error).localizedDescription, maxLength: 300) }
            built = chainCount
        }
    }

    private func challenged(_ metadata: sec_protocol_metadata_t) {
        var names: [String] = []
        sec_protocol_metadata_access_distinguished_names(metadata) { dn in
            guard names.count < 20 else { return }
            guard let data = (dn as AnyObject) as? Data else { return }
            let bytes = [UInt8](data)
            if let n = try? X509.name(DER.parse(bytes[...])) { names.append(UntrustedText.display(X509.render(n), maxLength: 300)) }
        }
        lock.withLock { asked = true; issuers = names }
    }

    private func readMetadata(_ conn: NWConnection) {
        let remoteText: String? = {
            if case .hostPort(let h, let p)? = conn.currentPath?.remoteEndpoint {
                let hs = "\(h)".split(separator: "%").first.map(String.init) ?? "\(h)"
                return hs.contains(":") ? "[\(hs)]:\(p)" : "\(hs):\(p)"
            }
            return nil
        }()
        guard let m = conn.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata else {
            lock.withLock { remote = remoteText }
            return
        }
        let meta = m.securityProtocolMetadata
        let v = sec_protocol_metadata_get_negotiated_tls_protocol_version(meta).rawValue
        let c = sec_protocol_metadata_get_negotiated_tls_ciphersuite(meta).rawValue
        lock.withLock {
            remote = remoteText
            version = TLSNames.version(v)
            deprecated = TLSNames.isDeprecated(v)
            cipher = TLSNames.cipher(c)
        }
    }

    static func describe(_ e: NWError) -> String {
        switch e {
        case .tls(let s): return "TLS handshake failed (\(s)). The server may need an older or newer TLS version, a client certificate, or a different server name."
        case .posix(let p) where p == .ECONNREFUSED: return "Connection refused."
        case .posix(let p) where p == .ETIMEDOUT: return "No answer."
        case .dns: return "That name doesn't resolve."
        default: return UntrustedText.display("\(e)", maxLength: 300)
        }
    }

    func report() -> TLSReport {
        lock.withLock {
            let chain = sent.map { d -> TLSCertificate in
                let bytes = [UInt8](d)
                var summary: X509Summary?, problem: String?
                do { summary = try X509.decode(bytes) } catch { problem = (error as? DERError)?.description ?? "\(error)" }
                if var s = summary { s.sanitize(); summary = s }
                return TLSCertificate(summary: summary, decodeProblem: problem,
                                      pem: "-----BEGIN CERTIFICATE-----\n" + d.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]) + "\n-----END CERTIFICATE-----",
                                      sha256: DER.hex(Array(SHA256.hash(data: d))), sha1: DER.hex(Array(Insecure.SHA1.hash(data: d))), bytes: d.count)
            }
            return TLSReport(host: host, port: port, serverName: sni, remoteAddress: remote, version: version,
                             deprecatedVersion: deprecated, cipher: cipher, alpn: alpn, handshakeMs: handshakeMs,
                             trusted: trusted && !sent.isEmpty, trustProblem: trustProblem, builtChainLength: built, chain: chain,
                             clientCertificateRequested: asked, acceptableIssuers: issuers,
                             clientCertificateSent: asked ? client?.subject : nil,
                             error: version == nil ? error : nil)
        }
    }
}

extension X509Summary {
    /// Certificate text is untrusted: strip hidden characters and cap lengths before it reaches the screen.
    mutating func sanitize() {
        func c(_ s: String, _ n: Int = 300) -> String { UntrustedText.display(s, maxLength: n) }
        issuer = c(issuer, 600); subject = c(subject, 600); subjectCommonName = subjectCommonName.map { c($0) }
        subjectAltNames = subjectAltNames.map { c($0) }
        ocsp = ocsp.map { c($0) }; caIssuers = caIssuers.map { c($0) }; crl = crl.map { c($0) }
    }
}
