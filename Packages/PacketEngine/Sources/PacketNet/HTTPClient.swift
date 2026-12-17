import Foundation
import Security
import CryptoKit
import PacketCore

// MARK: - What one request found

public struct HTTPReport: Codable, Sendable, Equatable {
    public struct Hop: Codable, Sendable, Equatable {
        public var status: Int
        public var from: String
        public var location: String
    }
    /// The final request's phases, in milliseconds. A reused or proxied connection leaves some nil.
    public struct Timing: Codable, Sendable, Equatable {
        public var dnsMs: Double?
        public var connectMs: Double?
        public var tlsMs: Double?
        public var waitMs: Double?
        public var downloadMs: Double?
        public var totalMs: Double
    }
    public struct TLS: Codable, Sendable, Equatable {
        public var version: String?
        public var deprecatedVersion: Bool
        public var cipher: String?
        public var trusted: Bool
        public var trustProblem: String?
        public var errorsIgnored: Bool
        public var chain: [String]           // subject summaries, leaf first
    }

    public var url: String
    public var method: String
    public var finalURL: String?
    public var status: Int?
    public var reason: String?
    public var protocolName: String?         // "h2", "http/1.1", "h3"
    public var remoteAddress: String?
    public var headers: [HTTPHeader]
    public var redirects: [Hop]
    public var timing: Timing?
    public var tls: TLS?
    public var contentType: String?
    public var bodyBytes: Int
    public var bodyTruncated: Bool
    public var bodySHA256: String?           // only for a complete body
    public var preview: String?              // text bodies only
    public var error: String?

    /// The same report with secret header values replaced by their length (for History).
    public var redacted: HTTPReport {
        var r = self
        r.headers = headers.map(\.redacted)
        return r
    }
}

public struct HTTPOptions: Sendable, Equatable {
    public var method = "GET"
    public var headers: [HTTPHeader] = []
    public var body = Data()
    public var followRedirects = false
    public var ignoreCertificateErrors = false
    public var timeout: TimeInterval = 15
    public init() {}
}

public enum HTTPTargetError: Error, Equatable, CustomStringConvertible {
    case empty, scheme(String), noHost, credentials
    public var description: String {
        switch self {
        case .empty: "Type a URL or a host."
        case .scheme(let s): "Only http and https, not \(s)."
        case .noHost: "That URL has no host."
        case .credentials: "Credentials in the URL aren't sent. Use an Authorization header (it isn't saved to History)."
        }
    }
}

public enum HTTPTarget {
    /// What the user typed, as a URL: a bare host or path gets https://.
    public static func url(from text: String) throws(HTTPTargetError) -> URL {
        var t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty else { throw .empty }
        // A bare IPv6 address needs brackets in a URL: 2001:db8::1 → [2001:db8::1]; a zone's % is escaped.
        if !t.contains("://"), !t.hasPrefix("["), let v6 = HostLookup.ipv6Literal(t) {
            t = "[" + v6.replacingOccurrences(of: "%", with: "%25") + "]"
        }
        let withScheme = t.contains("://") ? t : "https://" + t
        guard let c = URLComponents(string: withScheme), let scheme = c.scheme?.lowercased() else { throw .noHost }
        guard scheme == "http" || scheme == "https" else { throw .scheme(scheme) }
        guard c.user == nil, c.password == nil else { throw .credentials }
        guard let host = c.host, !host.isEmpty, let url = c.url else { throw .noHost }
        return url
    }
}

// MARK: - The request

public enum HTTPClient {
    public static let userAgent = "PacketWise/1.0 (HTTP)"
    public static let maxBodyBytes = 2 * 1024 * 1024
    static let previewBytes = 64 * 1024
    static let maxRedirects = 10

    /// One request, one tap. No cookies, no cache, no stored credentials. With `ignoreCertificateErrors`
    /// an untrusted certificate is accepted for this request only and the run is logged as insecure.
    public static func run(_ url: URL, options: HTTPOptions, run: UUID = UUID()) async -> HTTPReport {
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: options.timeout)
        req.httpMethod = options.method
        req.httpShouldHandleCookies = false
        req.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        req.setValue("*/*", forHTTPHeaderField: "Accept")
        for h in options.headers { req.setValue(h.value, forHTTPHeaderField: h.name) }
        if HTTPMethod.takesBody(options.method), !options.body.isEmpty { req.httpBody = options.body }

        let host = url.host() ?? ""
        let port = UInt16(url.port ?? (url.scheme == "http" ? 80 : 443))
        let size = options.body.count + options.headers.reduce(0) { $0 + $1.name.utf8.count + $1.value.utf8.count + 4 }
        var note = "HTTP \(options.method) \(url.path().isEmpty ? "/" : url.path())"
        if options.ignoreCertificateErrors { note += " · INSECURE: certificate errors ignored" }

        let exchange = HTTPExchange(options: options)
        let request = req
        var error: String?
        do {
            error = try await Courier.shared.send(ActivityEntry(proto: .http, destination: host, port: port, bytes: size, note: note), run: run) {
                await exchange.perform(request)
            }
        } catch {
            return exchange.report(url: url, error: "Stopped")
        }
        for hop in exchange.followedHops() {   // each followed redirect is its own request
            let u = URL(string: hop.location)
            await Courier.shared.note(ActivityEntry(proto: .http, destination: u?.host() ?? hop.location,
                                                    port: u.map { UInt16($0.port ?? ($0.scheme == "http" ? 80 : 443)) },
                                                    note: "HTTP redirect from \(hop.status)"), run: run)
        }
        return exchange.report(url: url, error: error)
    }
}

/// Holds the task's delegate callbacks. Callbacks arrive on URLSession's queue; every field is behind the lock.
final class HTTPExchange: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let options: HTTPOptions
    private let lock = NSLock()
    private var body = Data()
    private var truncated = false
    private var response: HTTPURLResponse?
    private var hops: [HTTPReport.Hop] = []
    private var followed = 0
    private var metrics: URLSessionTaskMetrics?
    private var tls: HTTPReport.TLS?
    private var continuation: CheckedContinuation<String?, Never>?

    init(options: HTTPOptions) { self.options = options }

    /// Runs the request; returns an error description, or nil.
    func perform(_ req: URLRequest) async -> String? {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.urlCache = nil
        cfg.httpCookieStorage = nil
        cfg.urlCredentialStorage = nil
        cfg.httpShouldSetCookies = false
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.timeoutIntervalForRequest = options.timeout
        cfg.timeoutIntervalForResource = options.timeout * 4
        let session = URLSession(configuration: cfg, delegate: self, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }   // the session holds its delegate until invalidated
        let task = session.dataTask(with: req)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (c: CheckedContinuation<String?, Never>) in
                lock.withLock { continuation = c }
                task.resume()
            }
        } onCancel: {
            task.cancel()
        }
    }

    func followedHops() -> [HTTPReport.Hop] { lock.withLock { Array(hops.prefix(followed)) } }

    // MARK: Delegate

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)   // no saved credentials exist to offer
            return
        }
        var cfError: CFError?
        let trusted = SecTrustEvaluateWithError(trust, &cfError)
        let chain = (SecTrustCopyCertificateChain(trust) as? [SecCertificate] ?? []).prefix(10).map {
            UntrustedText.display((SecCertificateCopySubjectSummary($0) as String?) ?? "(no subject)", maxLength: 160)
        }
        let problem = cfError.map { UntrustedText.display(($0 as Error).localizedDescription, maxLength: 300) }
        let accept = trusted || options.ignoreCertificateErrors
        lock.withLock {
            tls = HTTPReport.TLS(version: nil, deprecatedVersion: false, cipher: nil, trusted: trusted, trustProblem: problem,
                                 errorsIgnored: !trusted && accept, chain: Array(chain))
        }
        if accept { completionHandler(.useCredential, URLCredential(trust: trust)) }
        else { completionHandler(.cancelAuthenticationChallenge, nil) }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        let follow: Bool = lock.withLock {
            hops.append(.init(status: response.statusCode, from: response.url?.absoluteString ?? "",
                              location: request.url?.absoluteString ?? ""))
            let go = options.followRedirects && followed < HTTPClient.maxRedirects
            if go { followed += 1 }
            return go
        }
        completionHandler(follow ? Self.dropSecrets(request, leaving: response.url) : nil)
    }

    /// Like curl: credentials typed for one site don't follow a redirect to another host, scheme or port.
    static func dropSecrets(_ request: URLRequest, leaving from: URL?) -> URLRequest {
        guard let to = request.url, let from,
              to.host?.lowercased() != from.host?.lowercased() || to.scheme?.lowercased() != from.scheme?.lowercased()
                || to.port != from.port else { return request }
        var next = request
        for name in (request.allHTTPHeaderFields ?? [:]).keys where HTTPHeader.isSensitive(name) {
            next.setValue(nil, forHTTPHeaderField: name)
        }
        return next
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void) {
        lock.withLock { self.response = response as? HTTPURLResponse }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let full: Bool = lock.withLock {
            let room = HTTPClient.maxBodyBytes - body.count
            if data.count > room { body.append(data.prefix(room)); truncated = true; return true }
            body.append(data)
            return false
        }
        if full { dataTask.cancel() }   // enough to show; the rest isn't downloaded
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        lock.withLock { self.metrics = metrics }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let c: CheckedContinuation<String?, Never>? = lock.withLock {
            defer { continuation = nil }
            return continuation
        }
        c?.resume(returning: describe(error))
    }

    private func describe(_ error: Error?) -> String? {
        guard let error else { return nil }
        let ns = error as NSError
        if ns.domain == NSURLErrorDomain {
            switch ns.code {
            case NSURLErrorCancelled:
                return lock.withLock {
                    if truncated { return nil }
                    if let t = tls, !t.trusted, !t.errorsIgnored {
                        return "The certificate isn't trusted: \(t.trustProblem ?? "no reason given"). Turn on Ignore certificate errors to see the reply anyway."
                    }
                    return "Stopped"
                }
            case NSURLErrorAppTransportSecurityRequiresSecureConnection:
                return "iOS blocks plain http:// to internet names (App Transport Security). Use https://, or an IP address or .local name on your network."
            case NSURLErrorTimedOut: return "No answer in \(Int(options.timeout)) s."
            case NSURLErrorCannotFindHost, NSURLErrorDNSLookupFailed: return "That name doesn't resolve."
            case NSURLErrorCannotConnectToHost: return "Connection refused or unreachable."
            case NSURLErrorNotConnectedToInternet: return "No network."
            case NSURLErrorServerCertificateUntrusted, NSURLErrorServerCertificateHasBadDate,
                 NSURLErrorServerCertificateHasUnknownRoot, NSURLErrorServerCertificateNotYetValid:
                return "The certificate isn't trusted. Turn on Ignore certificate errors to see the reply anyway."
            default: break
            }
        }
        return UntrustedText.display(ns.localizedDescription, maxLength: 300)
    }

    // MARK: Report

    func report(url: URL, error: String?) -> HTTPReport {
        lock.withLock {
            var timing: HTTPReport.Timing?
            var proto: String?, remote: String?
            var t = tls
            if let m = metrics {
                let tx = m.transactionMetrics.last { $0.resourceFetchType == .networkLoad } ?? m.transactionMetrics.last
                if let tx {
                    timing = HTTPReport.Timing(dnsMs: ms(tx.domainLookupStartDate, tx.domainLookupEndDate),
                                               connectMs: ms(tx.connectStartDate, tx.secureConnectionStartDate ?? tx.connectEndDate),
                                               tlsMs: ms(tx.secureConnectionStartDate, tx.secureConnectionEndDate),
                                               waitMs: ms(tx.requestStartDate, tx.responseStartDate),
                                               downloadMs: ms(tx.responseStartDate, tx.responseEndDate),
                                               totalMs: m.taskInterval.duration * 1000)
                    proto = tx.networkProtocolName
                    if let a = tx.remoteAddress { remote = tx.remotePort.map { a.contains(":") ? "[\(a)]:\($0)" : "\(a):\($0)" } ?? a }
                    if let v = tx.negotiatedTLSProtocolVersion {
                        t = t ?? HTTPReport.TLS(version: nil, deprecatedVersion: false, cipher: nil, trusted: true,
                                                trustProblem: nil, errorsIgnored: false, chain: [])
                        t?.version = TLSNames.version(v.rawValue)
                        t?.deprecatedVersion = TLSNames.isDeprecated(v.rawValue)
                    }
                    if let c = tx.negotiatedTLSCipherSuite { t?.cipher = TLSNames.cipher(c.rawValue) }
                }
            }
            var headers: [HTTPHeader] = []
            if let r = response {
                for (k, v) in r.allHeaderFields {
                    headers.append(HTTPHeader(name: UntrustedText.display("\(k)", maxLength: 100),
                                              value: UntrustedText.display("\(v)", maxLength: 2000)))
                }
                headers.sort { $0.name.lowercased() < $1.name.lowercased() }
            }
            let contentType = response?.value(forHTTPHeaderField: "Content-Type").map { UntrustedText.display($0, maxLength: 200) }
            let bytes = [UInt8](body.prefix(HTTPClient.previewBytes))
            let isText = !body.isEmpty && HTTPBody.isText(contentType: contentType, firstBytes: bytes)
            return HTTPReport(
                url: url.absoluteString, method: options.method,
                finalURL: response?.url?.absoluteString, status: response?.statusCode,
                reason: response.flatMap { HTTPStatus.reason($0.statusCode) },
                protocolName: proto, remoteAddress: remote, headers: headers, redirects: hops,
                timing: timing, tls: url.scheme == "https" || t?.version != nil ? t : nil,
                contentType: contentType, bodyBytes: body.count, bodyTruncated: truncated,
                bodySHA256: truncated || body.isEmpty ? nil : SHA256.hash(data: body).map { String(format: "%02x", $0) }.joined(),
                preview: isText ? HTTPBody.preview(bytes) : nil,
                error: error)
        }
    }

    private func ms(_ a: Date?, _ b: Date?) -> Double? {
        guard let a, let b, b >= a else { return nil }
        return b.timeIntervalSince(a) * 1000
    }
}
