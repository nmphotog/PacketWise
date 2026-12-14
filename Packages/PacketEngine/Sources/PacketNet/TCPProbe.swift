import Foundation
import Network

public enum TCPProbeOutcome: String, Sendable, Equatable {
    case open       // handshake completed (SYN-ACK)
    case closed     // actively refused (RST)
    case filtered   // no answer before the timeout
}

public struct TCPProbeResult: Sendable, Equatable {
    public let outcome: TCPProbeOutcome
    /// Time from starting the connection to the answer; nil when filtered.
    public let rtt: Duration?
    /// A host that answered at all (open or closed) is alive.
    public var isAlive: Bool { outcome != .filtered }
}

/// One TCP connect to one port. No raw sockets on iOS, so "TCP probe" means a full connect,
/// closed right after the handshake. Call it inside `Courier.send` so the clock starts only after
/// the Courier releases the probe.
public enum TCPProbe {
    public static func connect(host: String, port: UInt16, timeout: Duration) async -> TCPProbeResult {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            return TCPProbeResult(outcome: .filtered, rtt: nil)
        }
        let queue = DispatchQueue(label: "tcpprobe.\(host).\(port)")
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        let once = OnceFlag()
        let clock = ContinuousClock()

        return await withTaskCancellationHandler {
            await withCheckedContinuation { (cont: CheckedContinuation<TCPProbeResult, Never>) in
                let start = clock.now
                let finish: @Sendable (TCPProbeOutcome) -> Void = { outcome in
                    guard once.claim() else { return }
                    conn.stateUpdateHandler = nil
                    conn.cancel()
                    cont.resume(returning: TCPProbeResult(outcome: outcome,
                                                          rtt: outcome == .filtered ? nil : clock.now - start))
                }
                conn.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        finish(.open)
                    case .waiting(let error), .failed(let error):
                        if case .posix(.ECONNREFUSED) = error { finish(.closed) }
                        else if case .failed = state { finish(.filtered) }
                    case .cancelled:
                        finish(.filtered)
                    default:
                        break
                    }
                }
                conn.start(queue: queue)
                let seconds = Double(timeout.components.seconds) + Double(timeout.components.attoseconds) / 1e18
                queue.asyncAfter(deadline: .now() + seconds) { finish(.filtered) }
            }
        } onCancel: {
            conn.cancel()
        }
    }
}

/// Lets exactly one caller through, from any thread.
final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func claim() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}
