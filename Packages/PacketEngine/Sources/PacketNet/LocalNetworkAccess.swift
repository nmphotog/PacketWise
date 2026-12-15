import Foundation
import Network

/// Whether iOS is blocking this app from the local network (Settings › Privacy & Security ›
/// Local Network). There's no API that answers directly; the reliable sign is a Bonjour browse
/// that iOS parks in `.waiting` with the DNS-SD error "policy denied". Asking may show the
/// permission prompt the first time, the same prompt Discover would show anyway.
public enum LocalNetworkAccess {
    public enum Status: Sendable, Equatable { case denied, notDenied }

    /// kDNSServiceErr_PolicyDenied from dns_sd.h.
    static let policyDenied: Int32 = -65570

    /// Browses one service type that's declared in Info.plist (NSBonjourServices) for up to `wait`.
    public static func check(wait: Duration = .seconds(1)) async -> Status {
        let browser = NWBrowser(for: .bonjour(type: "_http._tcp", domain: "local."), using: .tcp)
        let queue = DispatchQueue(label: "packetwise.localnetwork")
        let once = OnceFlag()
        return await withCheckedContinuation { (cont: CheckedContinuation<Status, Never>) in
            let finish: @Sendable (Status) -> Void = { s in
                guard once.claim() else { return }
                browser.stateUpdateHandler = nil
                browser.cancel()
                cont.resume(returning: s)
            }
            browser.stateUpdateHandler = { state in
                switch state {
                case .waiting(let e), .failed(let e):
                    if case .dns(let code) = e, code == policyDenied { finish(.denied) }
                default:
                    break
                }
            }
            browser.start(queue: queue)
            queue.asyncAfter(deadline: .now() + wait.inSeconds) { finish(.notDenied) }
        }
    }
}
