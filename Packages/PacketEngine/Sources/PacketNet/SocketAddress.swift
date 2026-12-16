import Darwin

/// An IPv4 or IPv6 socket address built from a literal.
struct SocketAddress: Sendable {
    let family: Int32
    private let storage: sockaddr_storage
    private let length: socklen_t

    init?(_ text: String, port: UInt16) {
        var ss = sockaddr_storage()
        var v4 = sockaddr_in()
        if inet_pton(AF_INET, text, &v4.sin_addr) == 1 {
            v4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            v4.sin_family = sa_family_t(AF_INET)
            v4.sin_port = port.bigEndian
            withUnsafeMutablePointer(to: &ss) { $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee = v4 } }
            family = AF_INET
            length = socklen_t(MemoryLayout<sockaddr_in>.size)
        } else {
            var v6 = sockaddr_in6()
            guard inet_pton(AF_INET6, text, &v6.sin6_addr) == 1 else { return nil }
            v6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            v6.sin6_family = sa_family_t(AF_INET6)
            v6.sin6_port = port.bigEndian
            withUnsafeMutablePointer(to: &ss) { $0.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee = v6 } }
            family = AF_INET6
            length = socklen_t(MemoryLayout<sockaddr_in6>.size)
        }
        storage = ss
    }

    /// An IPv4 address held as a number in host byte order.
    init(ipv4 host: UInt32, port: UInt16 = 0) {
        var v4 = sockaddr_in()
        v4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        v4.sin_family = sa_family_t(AF_INET)
        v4.sin_port = port.bigEndian
        v4.sin_addr.s_addr = host.bigEndian
        var ss = sockaddr_storage()
        withUnsafeMutablePointer(to: &ss) { $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee = v4 } }
        storage = ss
        family = AF_INET
        length = socklen_t(MemoryLayout<sockaddr_in>.size)
    }

    /// The address as the C calls want it.
    func withSockaddr<R>(_ body: (UnsafePointer<sockaddr>, socklen_t) -> R) -> R {
        var ss = storage
        return withUnsafePointer(to: &ss) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, length) } }
    }

    func connect(_ fd: Int32) -> Int32 {
        withSockaddr { Darwin.connect(fd, $0, $1) }
    }

    /// One datagram to this address; returns sendto's result.
    func send(_ fd: Int32, _ bytes: [UInt8]) -> Int {
        bytes.withUnsafeBytes { buf in withSockaddr { sendto(fd, buf.baseAddress, buf.count, 0, $0, $1) } }
    }

    /// True when an IPv4 datagram came from this address and port.
    func isSource(_ from: sockaddr_in) -> Bool {
        guard family == AF_INET else { return false }
        var ss = storage
        let me = withUnsafePointer(to: &ss) { $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee } }
        return me.sin_addr.s_addr == from.sin_addr.s_addr && me.sin_port == from.sin_port
    }
}
