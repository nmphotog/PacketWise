import Foundation
import Darwin
import PacketCore

/// One server's answer to a time check, saved as the run's output.
public struct TimeCheck: Codable, Sendable, Identifiable {
    public var id: String { server }
    public let server: String
    public var address: String?
    public var offsetMs: Double?          // server minus this phone: positive means the server is ahead
    public var delayMs: Double?
    public var stratum: Int?
    public var reference: String?
    public var leap: Int?
    public var precision: Int?
    public var rootDelayMs: Double?
    public var rootDispersionMs: Double?
    public var kiss: String?              // Kiss-o'-Death code, when the server refused
    public var error: String?

    public init(server: String) { self.server = server }

    /// Beyond 5 minutes Kerberos refuses tickets; beyond a second is already worth a look.
    public var verdict: Verdict {
        guard error == nil, kiss == nil, let o = offsetMs else { return .noAnswer }
        let a = abs(o)
        return a < 100 ? .inStep : a < 300_000 ? .off : .badlyOff
    }
    public enum Verdict: String, Sendable { case inStep = "in step", off, badlyOff = "badly off", noAnswer = "no answer" }
}

public struct TimeReport: Codable, Sendable {
    public var checks: [TimeCheck]
    public init(checks: [TimeCheck]) { self.checks = checks }
}

public enum TimeClientError: Error, LocalizedError {
    case socket(String), noReply, bad(String)
    public var errorDescription: String? {
        switch self {
        case .socket(let e): "Couldn't open a UDP socket: \(e)"
        case .noReply: "No NTP server answered on UDP 123 within 3 s. Many gateways and firewalls only serve time once it is turned on."
        case .bad(let e): "Unusable reply: \(e)"
        }
    }
}

/// Plain NTP (UDP 123): one request per server, through the Courier. Reads clocks; never sets one.
public enum TimeClient {
    static func now() -> Double {
        var ts = timespec()
        clock_gettime(CLOCK_REALTIME, &ts)
        return Double(ts.tv_sec) + Double(ts.tv_nsec) / 1e9 + NTP.unixOffset
    }

    public static func check(_ server: String, run: UUID) async -> TimeCheck {
        var c = TimeCheck(server: server)
        do {
            let address = try await HostLookup.ipv4(server)
            c.address = address
            let (reply, t4) = try await Courier.shared.send(
                ActivityEntry(proto: .udp, destination: address, port: NTP.port, bytes: 48, note: "NTP"), run: run) {
                try await query(address)
            }
            if let k = reply.kissCode { c.kiss = k; c.stratum = 0; return c }
            let m = NTP.measure(reply, received: t4)
            c.offsetMs = m.offset * 1000
            c.delayMs = m.delay * 1000
            c.stratum = reply.stratum
            c.reference = reply.referenceID
            c.leap = reply.leap
            c.precision = reply.precision
            c.rootDelayMs = reply.rootDelay * 1000
            c.rootDispersionMs = reply.rootDispersion * 1000
        } catch {
            c.error = error.localizedDescription
        }
        return c
    }

    static func query(_ address: String, port: UInt16 = NTP.port) async throws -> (NTP.Reply, Double) {
        try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                cont.resume(with: Result { try blockingQuery(address, port: port) })
            }
        }
    }

    static func blockingQuery(_ address: String, port: UInt16 = NTP.port) throws -> (NTP.Reply, Double) {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw TimeClientError.socket(String(cString: strerror(errno))) }
        defer { close(fd) }
        guard let to = SocketAddress(address, port: port), to.family == AF_INET else { throw TimeClientError.bad("bad address") }

        let t1 = now()
        let packet = NTP.request(transmit: t1)
        let sent = to.send(fd, packet)
        guard sent == packet.count else { throw TimeClientError.socket(String(cString: strerror(errno))) }

        let deadline = t1 + 3
        var buf = [UInt8](repeating: 0, count: 512)
        while now() < deadline {
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&pfd, 1, Int32(max(1, (deadline - now()) * 1000))) > 0 else { break }
            var from = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &from) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &len) }
            }
            let t4 = now()
            // Only the server we asked, from port 123, answering our own timestamp.
            guard n > 0, to.isSource(from) else { continue }
            do {
                return (try NTP.parse(Array(buf.prefix(n)), sentAt: t1), t4)
            } catch NTP.ParseError.notOurs {
                continue
            } catch {
                throw TimeClientError.bad("\(error)")
            }
        }
        throw TimeClientError.noReply
    }
}
