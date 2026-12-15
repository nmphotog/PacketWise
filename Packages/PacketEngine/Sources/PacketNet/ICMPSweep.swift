import Foundation
import Darwin
import PacketCore

/// Discovery's warm-up pass: one ICMP echo per address, paced by the Courier, answers collected by one listener.
/// Finds ping-answering hosts in seconds, and wakes ARP and the Wi-Fi radio before the TCP pass.
public enum ICMPSweep {

    public struct Hit: Sendable, Equatable {
        public let address: String
        public let rttMs: Double
        public let ttl: Int?
    }

    /// `interface` ties the sweep to the network being scanned, so it can't spill onto another one.
    public static func run(targets: [String], timeout: Duration = .seconds(1), interface: String? = nil, run: UUID) async throws -> [Hit] {
        guard !targets.isEmpty else { return [] }
        let socket = try ICMPSocket(ttl: nil, dontFragment: false, interface: interface)
        let book = SweepBook()
        let clock = ContinuousClock()

        let receiver = Task.detached(priority: .userInitiated) {
            socket.receiveLoop(until: { book.isStopped }) { message, from, at in
                book.record(message, from: from, at: at)
            }
        }

        do {
            for (i, target) in targets.enumerated() {
                try Task.checkCancellation()
                let seq = UInt16(truncatingIfNeeded: i + 1)
                try await Courier.shared.send(ActivityEntry(proto: .icmp, destination: target, bytes: 64, note: "sweep"), run: run) {
                    book.markSent(seq, to: target, at: clock.now)
                    socket.sendEcho(sequence: seq, to: target, payloadSize: 56)
                }
            }
            try await Task.sleep(for: timeout)   // let the last answers arrive
        } catch {
            book.stop()
            await receiver.value
            throw error
        }
        book.stop()
        await receiver.value
        return book.hits
    }
}

/// Shared between the sender and the listener thread.
final class SweepBook: @unchecked Sendable {
    private let lock = NSLock()
    private var sent: [UInt16: (address: String, at: ContinuousClock.Instant)] = [:]
    private var found: [String: ICMPSweep.Hit] = [:]
    private var stopped = false

    var isStopped: Bool { lock.withLock { stopped } }
    var hits: [ICMPSweep.Hit] { lock.withLock { Array(found.values) } }

    func stop() { lock.withLock { stopped = true } }

    func markSent(_ seq: UInt16, to address: String, at: ContinuousClock.Instant) {
        lock.withLock { sent[seq] = (address, at) }
    }

    func record(_ m: ICMPCodec.Message, from: String, at: ContinuousClock.Instant) {
        guard m.type == ICMPCodec.echoReply else { return }
        lock.withLock {
            // Only a reply from the address we pinged with that sequence counts.
            guard let s = sent[m.sequence], s.address == from, found[from] == nil else { return }
            let rtt = at - s.at
            found[from] = ICMPSweep.Hit(address: from,
                                        rttMs: rtt.inMilliseconds,
                                        ttl: m.ipTTL)
        }
    }
}

extension ICMPSocket {
    /// Fire-and-forget echo for the sweep; the listener collects answers.
    func sendEcho(sequence: UInt16, to address: String, payloadSize: Int) {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        guard inet_pton(AF_INET, address, &addr.sin_addr) == 1 else { return }
        let packet = ICMPCodec.makeEchoRequest(identifier: identifier, sequence: sequence, payloadSize: payloadSize)
        _ = packet.withUnsafeBytes { buf in
            withUnsafePointer(to: &addr) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, buf.baseAddress, buf.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    /// Reads answers in 100 ms slices until `stop()` says so.
    func receiveLoop(until stop: () -> Bool, handle: (ICMPCodec.Message, String, ContinuousClock.Instant) -> Void) {
        var buf = [UInt8](repeating: 0, count: 65_535)
        let clock = ContinuousClock()
        while !stop() {
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&pfd, 1, 100) > 0 else { continue }
            var from = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &from) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &len) }
            }
            let at = clock.now
            guard n > 0, let m = ICMPCodec.parse(Array(buf.prefix(n))) else { continue }
            handle(m, Self.text(from.sin_addr), at)
        }
    }
}
