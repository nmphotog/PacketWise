/// IPv6 address scope, from the address text (RFC 4291, RFC 4193).
public enum IPv6Scope: String, Sendable, Equatable {
    case linkLocal   // fe80::/10
    case uniqueLocal // fc00::/7 (ULA)
    case global
    case loopback    // ::1

    public init(address: String) {
        let a = address.lowercased().split(separator: "%").first.map(String.init) ?? ""
        if a == "::1" { self = .loopback; return }
        let firstHextet = a.split(separator: ":", omittingEmptySubsequences: false).first.map(String.init) ?? ""
        let value = UInt16(firstHextet, radix: 16) ?? 0
        if value & 0xFFC0 == 0xFE80 { self = .linkLocal }
        else if value & 0xFE00 == 0xFC00 { self = .uniqueLocal }
        else { self = .global }
    }
}

public struct InterfaceIPv6: Sendable, Hashable {
    public let address: String   // compressed text, without the %scope suffix
    public let prefixLength: Int
    public var scope: IPv6Scope { IPv6Scope(address: address) }

    public init(address: String, prefixLength: Int) {
        self.address = address
        self.prefixLength = prefixLength
    }
}
