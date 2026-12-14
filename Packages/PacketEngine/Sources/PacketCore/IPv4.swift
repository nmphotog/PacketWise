/// IPv4 helpers. Addresses are `UInt32` in host byte order.
public enum IPv4 {
    /// Dotted-quad text, e.g. 3232235777 → "192.168.1.1".
    public static func string(_ v: UInt32) -> String {
        "\((v >> 24) & 0xff).\((v >> 16) & 0xff).\((v >> 8) & 0xff).\(v & 0xff)"
    }
}

/// An IPv4 interface address and its mask, with the subnet math derived from them.
public struct NetworkInterface: Sendable, Hashable {
    public let name: String
    public let address: UInt32   // host byte order
    public let netmask: UInt32   // host byte order

    public init(name: String, address: UInt32, netmask: UInt32) {
        self.name = name
        self.address = address
        self.netmask = netmask
    }

    public var prefixLength: Int { netmask.nonzeroBitCount }
    public var network: UInt32 { address & netmask }
    public var broadcast: UInt32 { network | ~netmask }
    public var cidr: String { "\(IPv4.string(network))/\(prefixLength)" }
}

extension NetworkInterface {
    /// The addresses a subnet scan covers, this device's own address left out. Subnets larger than
    /// /22 are limited to this device's /24 so a scan stays a few hundred probes. Empty for /31 and /32.
    public var scanTargets: [UInt32] {
        var first = network &+ 1
        var last = broadcast &- 1
        if prefixLength < 22 {
            let base = address & 0xFFFF_FF00
            first = base + 1
            last = base + 254
        }
        guard prefixLength < 31, first <= last else { return [] }
        return (first...last).filter { $0 != address }
    }
}
