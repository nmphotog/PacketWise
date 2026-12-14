import Foundation
import PacketCore

/// Catches firewall rejections during a port check. A TCP connect that meets a REJECT rule gets an
/// ICMP Unreachable back (firewalld's default is "admin prohibited"), and iOS reports that to the
/// app as "connection refused", the same as a real RST. Listening for the ICMP itself, matched by the
/// quoted destination address and port, tells the two apart.
public final class RejectWatcher: @unchecked Sendable {
    private let socket: ICMPSocket
    private let target: UInt32
    private let lock = NSLock()
    private var codes: [UInt16: UInt8] = [:]
    private var stopped = false
    private var task: Task<Void, Never>?

    init(socket: ICMPSocket, target: UInt32) {
        self.socket = socket
        self.target = target
    }

    /// Resolves the host and starts listening; nil if the host doesn't resolve or the socket can't open.
    public static func start(host: String) async -> RejectWatcher? {
        guard let ip = try? await ICMPPing.resolveIPv4(host), let target = IPv4Address.parse(ip),
              let socket = try? ICMPSocket(ttl: nil, dontFragment: false) else { return nil }
        let watcher = RejectWatcher(socket: socket, target: target)
        watcher.task = Task.detached(priority: .userInitiated) { [watcher] in
            socket.receiveLoop(until: { watcher.isStopped }) { m, _, _ in watcher.record(m) }
        }
        return watcher
    }

    var isStopped: Bool { lock.withLock { stopped } }

    /// Stops listening and returns the ICMP unreachable code seen for each rejected port.
    public func stop() async -> [UInt16: UInt8] {
        lock.withLock { stopped = true }
        await task?.value
        return lock.withLock { codes }
    }

    func record(_ m: ICMPCodec.Message) {
        guard m.type == ICMPCodec.unreachable, m.embeddedProtocol == 6,
              m.embeddedDestination == target, let port = m.embeddedDestinationPort else { return }
        lock.withLock { codes[port] = m.code }
    }

    /// Words for an ICMP unreachable code, as firewalls use them.
    public static func reason(_ code: UInt8) -> String {
        switch code {
        case 13: "administratively prohibited"
        case 9, 10: "prohibited"
        case 3: "port unreachable"
        case 1: "host unreachable"
        case 0: "network unreachable"
        default: "unreachable, code \(code)"
        }
    }
}
