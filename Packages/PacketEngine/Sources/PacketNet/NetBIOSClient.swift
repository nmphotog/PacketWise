import Foundation
import Darwin
import PacketCore

/// Asks hosts for their NetBIOS names (node status, unicast UDP 137). Windows and Samba answer;
/// everything else refuses or stays quiet. Each query goes through the Courier.
public enum NetBIOS {
    public static func status(of ip: String, port: UInt16 = NetBIOSCodec.port,
                              timeout: Duration = .seconds(1), interface: String? = nil, run: UUID) async -> NetBIOSStatus? {
        let id = UInt16.random(in: 1...UInt16.max)
        let query = NetBIOSCodec.nodeStatusRequest(id: id)
        let reply = try? await Courier.shared.send(
            ActivityEntry(proto: .udp, destination: ip, port: port, bytes: query.count, note: "netbios node status"), run: run) {
            await withCheckedContinuation { (cont: CheckedContinuation<[UInt8]?, Never>) in
                DispatchQueue.global(qos: .userInitiated).async { cont.resume(returning: exchange(query, ip, port, timeout, interface)) }
            }
        }
        guard let reply else { return nil }
        return NetBIOSCodec.parse(reply, expectedID: id)
    }

    /// Statuses for every address that answered, keyed by address.
    public static func statuses(of ips: [String], interface: String? = nil, run: UUID) async -> [String: NetBIOSStatus] {
        await withTaskGroup(of: NetBIOSOutcome.self) { group in
            for ip in ips { group.addTask { NetBIOSOutcome(ip, await status(of: ip, interface: interface, run: run)) } }
            var out: [String: NetBIOSStatus] = [:]
            for await o in group { if let s = o.status { out[o.ip] = s } }
            return out
        }
    }

    /// One host's answer as a single reference: task groups pass small values only (PROJECT_BRIEF working rules).
    final class NetBIOSOutcome: Sendable {
        let ip: String
        let status: NetBIOSStatus?
        init(_ ip: String, _ status: NetBIOSStatus?) { self.ip = ip; self.status = status }
    }

    private static func exchange(_ query: [UInt8], _ ip: String, _ port: UInt16, _ timeout: Duration, _ interface: String?) -> [UInt8]? {
        guard let address = SocketAddress(ip, port: port) else { return nil }
        let fd = socket(address.family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        if let interface { ICMPSocket.bind(fd, to: interface) }
        guard address.connect(fd) == 0,
              query.withUnsafeBytes({ send(fd, $0.baseAddress, $0.count, 0) }) == query.count else { return nil }
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard poll(&pfd, 1, timeout.pollMilliseconds) > 0 else { return nil }
        var buf = [UInt8](repeating: 0, count: 1500)
        let n = recv(fd, &buf, buf.count, 0)
        return n > 0 ? Array(buf.prefix(n)) : nil   // ECONNREFUSED: nothing listening
    }
}
