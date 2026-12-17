import Foundation
import Network
import Darwin
import PacketCore

/// What this device's active network looks like right now. Read-only: nothing is sent.
public struct NetworkSnapshot: Sendable {
    public enum Kind: String, Sendable { case wifi = "Wi-Fi", wired = "Ethernet", cellular = "Cellular", other = "Network", none = "Offline" }

    public var kind: Kind
    public var ipv4: NetworkInterface?
    public var ipv6: [InterfaceIPv6]
    public var gateways: [String]
    public var dnsServers: [String]

    /// The first IPv4 gateway. iOS can list an IPv6 (fe80::) gateway first on a dual-stack LAN.
    public var gateway4: String? { gateways.first { PacketCore.IPv4Address.parse($0) != nil } }

    public static let empty = NetworkSnapshot(kind: .none, ipv4: nil, ipv6: [], gateways: [], dnsServers: [])

    /// Reads the interface (getifaddrs), the path (NWPathMonitor: type and gateways) and the resolver's DNS servers.
    public static func current() async -> NetworkSnapshot {
        let path = await currentPath()
        let v4 = NetworkInterface.primary()
        let name = v4?.name ?? path.availableInterfaces.first(where: { $0.type == .wifi || $0.type == .wiredEthernet })?.name

        var kind = Kind.none
        if path.status == .satisfied || v4 != nil {
            let match = path.availableInterfaces.first { $0.name == name }
            switch match?.type {
            case .wifi?: kind = .wifi
            case .wiredEthernet?: kind = .wired
            case .cellular?: kind = .cellular
            default: kind = v4 == nil ? .none : .other
            }
        }

        let gateways = path.gateways.compactMap { endpoint -> String? in
            if case .hostPort(let host, _) = endpoint { return hostText(host) }
            return nil
        }

        return NetworkSnapshot(kind: kind, ipv4: v4,
                               ipv6: name.map(ipv6Addresses(on:)) ?? [],
                               gateways: gateways,
                               dnsServers: DNSServers.current())
    }

    private static func currentPath() async -> NWPath {
        await withCheckedContinuation { (cont: CheckedContinuation<NWPath, Never>) in
            let monitor = NWPathMonitor()
            let once = OnceFlag()
            monitor.pathUpdateHandler = { path in
                guard once.claim() else { return }
                monitor.cancel()
                cont.resume(returning: path)
            }
            monitor.start(queue: DispatchQueue(label: "packetwise.snapshot"))
        }
    }

    private static func hostText(_ host: NWEndpoint.Host) -> String {
        switch host {
        case .ipv4(let a): return "\(a)"
        case .ipv6(let a): return "\(a)".split(separator: "%").first.map(String.init) ?? "\(a)"
        case .name(let n, _): return n
        @unknown default: return "\(host)"
        }
    }

    /// IPv6 addresses on one interface, sorted global first.
    static func ipv6Addresses(on name: String) -> [InterfaceIPv6] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return [] }
        defer { freeifaddrs(head) }
        var out: [InterfaceIPv6] = []
        var ptr = head
        while let p = ptr {
            let ifa = p.pointee
            ptr = ifa.ifa_next
            guard String(cString: ifa.ifa_name) == name,
                  let addr = ifa.ifa_addr, addr.pointee.sa_family == sa_family_t(AF_INET6) else { continue }
            var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            var sin6 = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
            inet_ntop(AF_INET6, &sin6.sin6_addr, &text, socklen_t(text.count))
            var prefix = 0
            if let mask = ifa.ifa_netmask {
                let m = mask.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                prefix = withUnsafeBytes(of: m) { $0.reduce(0) { $0 + $1.nonzeroBitCount } }
            }
            let s = String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            out.append(InterfaceIPv6(address: s, prefixLength: prefix))
        }
        let rank: (InterfaceIPv6) -> Int = { $0.scope == .global ? 0 : $0.scope == .uniqueLocal ? 1 : 2 }
        return out.sorted { rank($0) < rank($1) }
    }
}
