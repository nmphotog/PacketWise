import Foundation
import Darwin
import PacketCore

public enum PathMTUError: Error, LocalizedError {
    case noBaseline(String)
    case unexpected(String)
    public var errorDescription: String? {
        switch self {
        case .noBaseline(let h): "\(h) doesn't answer a small ping, so there's no path to measure."
        case .unexpected(let why): "The search stopped: \(why)"
        }
    }
}

public enum PathMTUEvent: Sendable {
    /// One probe's answer (the reply as Ping would show it) and what it means for the search.
    case probe(payload: Int, reply: PingReply, outcome: PathMTUSearch.Outcome)
    case done(PathMTUSearch)
}

/// Ping with Don't Fragment set, halving the payload to find the largest size that crosses.
/// Every probe goes through the Courier like any ping.
public enum PathMTUFinder {
    static let tooBigLocally = String(cString: strerror(EMSGSIZE))

    public static func run(host: String, run: UUID = UUID(), interface: String? = nil) -> AsyncThrowingStream<PathMTUEvent, Error> {
        AsyncThrowingStream { continuation in
            let task = Task {
                do {
                    let target = try await HostLookup.ipv4(host)
                    let socket = try ICMPSocket(ttl: nil, dontFragment: true, interface: interface)
                    var seq = 0
                    // Two tries before a size counts as vanished: one lost reply mustn't shrink the answer.
                    func probe(_ payload: Int) async throws -> (PingReply, PathMTUSearch.Outcome?) {
                        var last: PingReply?
                        for _ in 0..<2 {
                            try Task.checkCancellation()
                            seq += 1
                            let s = seq
                            let r = try await Courier.shared.send(
                                ActivityEntry(proto: .icmp, destination: target, bytes: 8 + payload, note: "path MTU \(payload + 28)"), run: run) {
                                await socket.echo(sequence: s, to: target, payloadSize: payload, timeout: .seconds(1))
                            }
                            if r.rttMs != nil { return (r, .crossed) }
                            if r.problem == "unreachable (code 4)" || r.problem == tooBigLocally { return (r, .refused) }
                            if r.problem != "timeout" { return (r, nil) }
                            last = r
                        }
                        return (last!, .vanished)
                    }

                    let (base, baseOutcome) = try await probe(0)
                    guard baseOutcome == .crossed else { throw PathMTUError.noBaseline(host) }
                    continuation.yield(.probe(payload: 0, reply: base, outcome: .crossed))

                    var search = PathMTUSearch()
                    while let size = search.next {
                        let (reply, outcome) = try await probe(size)
                        guard let outcome else { throw PathMTUError.unexpected(reply.problem ?? "no reply") }
                        search.record(size, outcome)
                        continuation.yield(.probe(payload: size, reply: reply, outcome: outcome))
                    }
                    continuation.yield(.done(search))
                    continuation.finish()
                } catch is CancellationError {
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }
}
