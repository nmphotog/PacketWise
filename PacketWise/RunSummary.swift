import SwiftUI
import SwiftData
import PacketCore
import PacketNet
import PacketStore

// MARK: - What each saved run is called and how it sums up in one line

extension ToolKind {
    var toolID: ToolID? {
        switch self {
        case .discovery: .discover
        case .ping: .ping
        case .trace: .trace
        case .ports: .ports
        case .dns: .dns
        case .whois: .whois
        case .tls: .tls
        case .identify: .identify
        case .http: .http
        case .time: .time
        case .wake: .wake
        case .calculator: .subnet
        case .unknown: nil
        }
    }
    var title: String { toolID?.title ?? "Run" }
    var symbol: String { toolID?.symbol ?? "questionmark.circle" }
}

/// One line describing a run's result, read from its saved output.
/// Whois output is a `RegistrationRecord`, saved with ISO 8601 dates.
func whoisRecord(_ data: Data) -> RegistrationRecord? {
    let d = JSONDecoder()
    d.dateDecodingStrategy = .iso8601
    return try? d.decode(RegistrationRecord.self, from: data)
}

enum RunSummary {
    static func line(_ run: Run) -> String {
        var s = result(run) ?? ""
        switch run.status {
        case .cancelled: s += s.isEmpty ? "Stopped" : " · stopped"
        case .failed: s = "Failed" + (run.errorText.map { ": \($0)" } ?? "")
        case .running: s = "Running"
        case .completed: break
        }
        return s
    }

    private static func result(_ run: Run) -> String? {
        guard let data = run.outputJSON else { return nil }
        let d = JSONDecoder()
        switch run.tool {
        case .discovery:
            guard let o = try? d.decode(Payload.DiscoverOutput.self, from: data) else { return nil }
            let n = o.hosts.count
            return "\(n) host\(n == 1 ? "" : "s")"
        case .ping:
            guard let o = try? d.decode(Payload.PingOutput.self, from: data) else { return nil }
            if let mtu = o.pathMTU { return "path MTU \(mtu)" + (o.mtuVerdict?.contains("black hole") == true ? " · black hole" : "") }
            return "\(o.sent) sent · \(Int(o.lossPercent.rounded()))% loss" + (o.avgMs.map { String(format: " · avg %.1f ms", $0) } ?? "")
        case .trace:
            guard let o = try? d.decode(Payload.TraceOutput.self, from: data) else { return nil }
            let reached = o.hops.last?.probes.contains { $0.kind == "destination" } == true
            let mode = (try? d.decode(Payload.TraceParams.self, from: run.parametersJSON))?.mode ?? ""
            return "\(mode) · \(o.hops.count) hops" + (reached ? "" : " · not reached")
        case .ports:
            guard let o = try? d.decode(Payload.PortsOutput.self, from: data) else { return nil }
            let open = o.rows.filter { $0.outcome == "open" }.count
            let rejected = o.rows.filter { $0.outcome == "rejected" }.count
            return "\(o.rows.count) ports · \(open) open" + (rejected > 0 ? ", \(rejected) rejected" : "")
        case .dns:
            guard let o = try? d.decode(Payload.DNSOutput.self, from: data) else { return nil }
            let type = (try? d.decode(Payload.DNSParams.self, from: run.parametersJSON))?.type ?? ""
            return [type, o.servers.first?.rcode].compactMap { $0 }.joined(separator: " · ")
        case .identify:
            guard let r = try? d.decode(IdentifyReport.self, from: data) else { return nil }
            return r.verdict.confidence == .none ? "no clear answer" : "\(r.verdict.label) · \(r.verdict.confidence.rawValue.lowercased())"
        case .tls:
            guard let r = try? d.decode(TLSReport.self, from: data) else { return nil }
            guard let v = r.version else { return r.chain.isEmpty ? r.error : "handshake failed" }
            var parts = [v, r.trusted ? "trusted" : "not trusted"]
            if let leaf = r.chain.first?.summary {
                let days = Int((TimeInterval(leaf.notAfter) - run.startedAt.timeIntervalSince1970) / 86_400)
                parts.append(days < 0 ? "expired" : "expires in \(days) days")
            }
            return parts.joined(separator: " · ")
        case .http:
            guard let r = try? d.decode(HTTPReport.self, from: data) else { return nil }
            guard let s = r.status else { return r.error }
            return ["\(s) \(r.reason ?? "")", r.timing.map { String(format: "%.0f ms", $0.totalMs) },
                    r.tls?.errorsIgnored == true ? "insecure" : nil].compactMap { $0 }.joined(separator: " · ")
        case .whois:
            guard let r = whoisRecord(data) else { return nil }
            switch r.kind {
            case "Domain":
                guard let e = r.expires else { return r.registrar ?? r.source.protocolName }
                let days = Int(e.timeIntervalSince(run.startedAt) / 86_400)
                return days < 0 ? "expired" : "expires in \(days) days"
            case "AS number": return r.name ?? r.query
            default: return [r.origin.map { "AS\($0.asn)" }, r.registry ?? r.organization].compactMap { $0 }.joined(separator: " · ")
            }
        case .wake:
            guard let o = try? d.decode(Payload.WakeOutput.self, from: data) else { return nil }
            return o.error == nil ? "\(o.sent) magic packet\(o.sent == 1 ? "" : "s") sent" : nil
        case .time:
            guard let r = try? d.decode(TimeReport.self, from: data) else { return nil }
            let worst = r.checks.compactMap(\.offsetMs).max { abs($0) < abs($1) }
            return worst.map { "worst " + TimeResultView.offset($0).replacingOccurrences(of: " this phone", with: "") }
                ?? "no answer"
        default:
            return nil
        }
    }
}
