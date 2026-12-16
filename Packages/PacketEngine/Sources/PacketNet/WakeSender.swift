import Foundation
import Darwin
import PacketCore

public enum WakeError: Error, LocalizedError {
    case socket(String), send(String)
    public var errorDescription: String? {
        switch self {
        case .socket(let e): "Couldn't open a UDP socket: \(e)"
        case .send(let e): "Couldn't send: \(e)"
        }
    }
}

/// Sends Wake-on-LAN magic packets over UDP. A woken machine doesn't answer, so success means "sent".
public enum WakeSender {
    /// Sends `count` copies, a quarter second apart, each through the Courier. Returns how many went out.
    public static func send(mac: [UInt8], to address: String, port: UInt16 = 9, count: Int = 3,
                            interface: String?, run: UUID) async throws -> Int {
        let packet = WakeOnLAN.magicPacket(mac)
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw WakeError.socket(String(cString: strerror(errno))) }
        defer { close(fd) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, socklen_t(MemoryLayout<Int32>.size))
        if let interface { ICMPSocket.bind(fd, to: interface) }   // never out over cellular

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, address, &addr.sin_addr) == 1 else { throw WakeError.send("not an IPv4 address: \(address)") }
        let target = addr

        var sent = 0
        for i in 0..<count {
            if i > 0 { try await Task.sleep(for: .milliseconds(250)) }
            let n = try await Courier.shared.send(
                ActivityEntry(proto: .udp, destination: address, port: port, bytes: packet.count, note: "Wake-on-LAN"), run: run) {
                var a = target
                return packet.withUnsafeBytes { buf in
                    withUnsafePointer(to: &a) { p in
                        p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            sendto(fd, buf.baseAddress, buf.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                }
            }
            if n != packet.count { throw WakeError.send(String(cString: strerror(errno))) }
            sent += 1
        }
        return sent
    }
}
