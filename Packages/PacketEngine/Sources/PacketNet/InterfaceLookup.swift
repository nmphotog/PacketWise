import Darwin
import PacketCore

extension NetworkInterface {
    /// The active Wi-Fi / Ethernet IPv4 interface (en*). Cellular (pdp_ip*) is never scanned.
    public static func primary() -> NetworkInterface? {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return nil }
        defer { freeifaddrs(head) }

        var found: [NetworkInterface] = []
        var ptr = head
        while let p = ptr {
            let ifa = p.pointee
            ptr = ifa.ifa_next

            let flags = Int32(ifa.ifa_flags)
            guard let addr = ifa.ifa_addr, let mask = ifa.ifa_netmask,
                  addr.pointee.sa_family == sa_family_t(AF_INET),
                  flags & IFF_UP != 0, flags & IFF_RUNNING != 0, flags & IFF_LOOPBACK == 0
            else { continue }

            let name = String(cString: ifa.ifa_name)
            guard name.hasPrefix("en") else { continue }
            let a = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            let m = mask.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            if (a >> 16) == 0xA9FE { continue } // skip 169.254.x.x link-local
            found.append(NetworkInterface(name: name, address: a, netmask: m))
        }
        return found.first { $0.name == "en0" } ?? found.first
    }
}
