import Foundation
import Darwin
import PacketCore

public struct DNSResult: Sendable {
    public let server: String
    public let response: DNSResponse
    public let rttMs: Double
    public let viaTCP: Bool
}

public enum DNSClientError: Error, LocalizedError, Equatable {
    case badServer(String), timeout, socket(String), mismatch
    public var errorDescription: String? {
        switch self {
        case .badServer(let s): "\(s) isn't an IP address"
        case .timeout: "No answer (timeout)"
        case .socket(let e): e
        case .mismatch: "Answer didn't match the question"
        }
    }
}

/// Our own DNS client: you choose the server, and see TTLs, flags and the rcode exactly as sent.
/// UDP first; TCP if the answer is truncated or TCP is forced. Every exchange goes through the Courier.
public enum DNSClient {

    public static func query(name: String, type: UInt16, server: String, forceTCP: Bool = false,
                             recursionDesired: Bool = true, timeout: Duration = .seconds(3),
                             run: UUID = UUID()) async throws -> DNSResult {
        guard let address = SocketAddress(server, port: 53) else { throw DNSClientError.badServer(server) }
        let id = UInt16.random(in: 0...UInt16.max)
        let q = try DNSCodec.query(name: name, type: type, id: id, recursionDesired: recursionDesired)
        let label = "\(DNSType(rawValue: type)?.label ?? "\(type)") \(name)"

        if !forceTCP {
            let (bytes, ms) = try await Courier.shared.send(
                ActivityEntry(proto: .dns, destination: server, port: 53, bytes: q.count, note: "udp " + label), run: run) {
                try await onQueue { try exchangeUDP(q, address, timeout) }
            }
            let r = try DNSCodec.parse(bytes)
            guard r.id == id else { throw DNSClientError.mismatch }
            if !r.truncated { return DNSResult(server: server, response: r, rttMs: ms, viaTCP: false) }
        }
        let (bytes, ms) = try await Courier.shared.send(
            ActivityEntry(proto: .dns, destination: server, port: 53, bytes: q.count + 2, note: "tcp " + label), run: run) {
            try await onQueue { try exchangeTCP(q, address, timeout) }
        }
        let r = try DNSCodec.parse(bytes)
        guard r.id == id else { throw DNSClientError.mismatch }
        return DNSResult(server: server, response: r, rttMs: ms, viaTCP: true)
    }

    private static func onQueue<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async { cont.resume(with: Result { try work() }) }
        }
    }

    // MARK: UDP

    private static func exchangeUDP(_ q: [UInt8], _ a: SocketAddress, _ timeout: Duration) throws -> ([UInt8], Double) {
        let fd = socket(a.family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw DNSClientError.socket(errText()) }
        defer { close(fd) }
        guard a.connect(fd) == 0 else { throw DNSClientError.socket(errText()) }
        let clock = ContinuousClock()
        let start = clock.now
        guard q.withUnsafeBytes({ send(fd, $0.baseAddress, $0.count, 0) }) == q.count else { throw DNSClientError.socket(errText()) }
        guard wait(fd, POLLIN, until: start + timeout) else { throw DNSClientError.timeout }
        var buf = [UInt8](repeating: 0, count: 4096)
        let n = recv(fd, &buf, buf.count, 0)
        guard n > 0 else { throw DNSClientError.socket(errText()) }
        return (Array(buf.prefix(n)), ms(clock.now - start))
    }

    // MARK: TCP (two-byte length prefix, RFC 1035 §4.2.2)

    private static func exchangeTCP(_ q: [UInt8], _ a: SocketAddress, _ timeout: Duration) throws -> ([UInt8], Double) {
        let fd = socket(a.family, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { throw DNSClientError.socket(errText()) }
        defer { close(fd) }
        let clock = ContinuousClock()
        let start = clock.now
        let deadline = start + timeout
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        if a.connect(fd) != 0 && errno != EINPROGRESS { throw DNSClientError.socket(errText()) }
        guard wait(fd, POLLOUT, until: deadline) else { throw DNSClientError.timeout }
        var soErr: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len)
        guard soErr == 0 else { throw DNSClientError.socket(String(cString: strerror(soErr))) }

        let framed = [UInt8(q.count >> 8), UInt8(q.count & 0xFF)] + q
        var sent = 0
        while sent < framed.count {
            guard wait(fd, POLLOUT, until: deadline) else { throw DNSClientError.timeout }
            let n = framed[sent...].withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
            guard n > 0 else { throw DNSClientError.socket(errText()) }
            sent += n
        }
        let header = try readExactly(fd, 2, deadline)
        let body = try readExactly(fd, Int(header[0]) << 8 | Int(header[1]), deadline)
        return (body, ms(clock.now - start))
    }

    private static func readExactly(_ fd: Int32, _ count: Int, _ deadline: ContinuousClock.Instant) throws -> [UInt8] {
        var out = [UInt8]()
        var buf = [UInt8](repeating: 0, count: max(count, 1))
        while out.count < count {
            guard wait(fd, POLLIN, until: deadline) else { throw DNSClientError.timeout }
            let n = recv(fd, &buf, count - out.count, 0)
            guard n > 0 else { throw DNSClientError.socket(n == 0 ? "Connection closed" : errText()) }
            out += buf.prefix(n)
        }
        return out
    }

    // MARK: Helpers

    private static func wait(_ fd: Int32, _ events: Int32, until deadline: ContinuousClock.Instant) -> Bool {
        let left = deadline - ContinuousClock.now
        let ms = max(0, left.components.seconds * 1000 + left.components.attoseconds / 1_000_000_000_000_000)
        var pfd = pollfd(fd: fd, events: Int16(events), revents: 0)
        return poll(&pfd, 1, Int32(ms)) > 0
    }

    private static func ms(_ d: Duration) -> Double {
        Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15
    }

    private static func errText() -> String { String(cString: strerror(errno)) }
}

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

    func connect(_ fd: Int32) -> Int32 {
        var ss = storage
        return withUnsafePointer(to: &ss) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, length) } }
    }
}
