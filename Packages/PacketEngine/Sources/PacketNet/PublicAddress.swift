import Foundation

/// The public (internet-facing) IP, on request only: it contacts an outside service.
/// Uses Cloudflare's trace endpoint over HTTPS and goes through the Courier, so it is logged.
public enum PublicAddress {
    public static let endpoint = URL(string: "https://1.1.1.1/cdn-cgi/trace")!

    public static func lookup(run: UUID = UUID()) async throws -> String {
        let data = try await Courier.shared.send(ActivityEntry(proto: .http, destination: "1.1.1.1", port: 443,
                                                               note: "public IP lookup"), run: run) {
            var request = URLRequest(url: endpoint, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 5)
            request.httpShouldHandleCookies = false
            let (data, _) = try await URLSession.shared.data(for: request)
            return data
        }
        guard let ip = parseTrace(String(decoding: data, as: UTF8.self)) else { throw URLError(.cannotParseResponse) }
        return ip
    }

    /// Cloudflare's trace is `key=value` lines; we want `ip=`.
    static func parseTrace(_ text: String) -> String? {
        for line in text.split(whereSeparator: \.isNewline) where line.hasPrefix("ip=") {
            let v = line.dropFirst(3).trimmingCharacters(in: .whitespaces)
            return v.isEmpty ? nil : v
        }
        return nil
    }
}
