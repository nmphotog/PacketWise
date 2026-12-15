import Foundation
import Network
import PacketCore

public struct BonjourService: Sendable, Hashable {
    public let name: String
    public let type: String
    public let domain: String
    public var address: String?
    public var port: UInt16?
}

/// Bonjour (mDNS/DNS-SD) discovery: browse the catalog's service types for a few seconds, then
/// resolve each service to an IPv4 address. Resolving uses a UDP "connection", which looks the
/// service up without sending it a packet. Needs Local Network permission and the same types in
/// Info.plist (NSBonjourServices).
public enum Bonjour {
    public static func discover(types: [String] = BonjourCatalog.types, browseFor: Duration = .seconds(3),
                                resolveTimeout: Duration = .seconds(2), run: UUID) async -> [BonjourService] {
        let services = await browse(types, for: browseFor, run: run)
        return await withTaskGroup(of: ResolvedService.self) { group in
            var it = services.makeIterator()
            for _ in 0..<16 {
                guard let s = it.next() else { break }
                group.addTask { ResolvedService(await resolve(s, timeout: resolveTimeout)) }
            }
            var out: [BonjourService] = []
            while let r = await group.next() {
                out.append(r.service)
                if let next = it.next() { group.addTask { ResolvedService(await resolve(next, timeout: resolveTimeout)) } }
            }
            return out
        }
    }

    static func browse(_ types: [String], for duration: Duration, run: UUID) async -> [BonjourService] {
        let box = ServiceBox()
        let queue = DispatchQueue(label: "packetwise.bonjour")
        // One activity-log entry for the browse; mDNSResponder sends the actual multicast queries.
        _ = try? await Courier.shared.send(ActivityEntry(proto: .mdns, destination: "224.0.0.251", port: 5353,
                                                         note: "browse \(types.count) service types"), run: run) {}
        let browsers = types.map { type -> NWBrowser in
            let b = NWBrowser(for: .bonjour(type: type, domain: "local."), using: .tcp)
            b.browseResultsChangedHandler = { results, _ in
                for r in results {
                    if case let .service(name, type, domain, _) = r.endpoint {
                        box.insert(BonjourService(name: name, type: type, domain: domain))
                    }
                }
            }
            b.start(queue: queue)
            return b
        }
        try? await Task.sleep(for: duration)
        for b in browsers { b.cancel() }
        return box.all
    }

    static func resolve(_ service: BonjourService, timeout: Duration) async -> BonjourService {
        let params = NWParameters.udp
        if let ip = params.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options { ip.version = .v4 }
        let conn = NWConnection(to: .service(name: service.name, type: service.type, domain: service.domain, interface: nil),
                                using: params)
        let queue = DispatchQueue(label: "packetwise.bonjour.resolve")
        let once = OnceFlag()
        let resolved: (String, UInt16)? = await withCheckedContinuation { cont in
            let finish: @Sendable ((String, UInt16)?) -> Void = { value in
                guard once.claim() else { return }
                conn.stateUpdateHandler = nil
                conn.cancel()
                cont.resume(returning: value)
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if case let .hostPort(host, port)? = conn.currentPath?.remoteEndpoint, let text = hostText(host) {
                        finish((text, port.rawValue))
                    } else {
                        finish(nil)
                    }
                case .failed, .cancelled: finish(nil)
                default: break
                }
            }
            conn.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout.inSeconds) { finish(nil) }
        }
        var out = service
        out.address = resolved?.0
        out.port = resolved?.1
        return out
    }

    private static func hostText(_ host: NWEndpoint.Host) -> String? {
        switch host {
        case .ipv4(let a):
            let b = [UInt8](a.rawValue)
            guard b.count == 4 else { return nil }
            return "\(b[0]).\(b[1]).\(b[2]).\(b[3])"
        case .ipv6, .name:
            return nil
        @unknown default:
            return nil
        }
    }
}

/// One resolved service as a single reference: task groups pass small values only (PROJECT_BRIEF working rules).
final class ResolvedService: Sendable {
    let service: BonjourService
    init(_ service: BonjourService) { self.service = service }
}

private final class ServiceBox: @unchecked Sendable {
    private let lock = NSLock()
    private var set = Set<BonjourService>()
    func insert(_ s: BonjourService) { lock.lock(); set.insert(s); lock.unlock() }
    var all: [BonjourService] { lock.lock(); defer { lock.unlock() }; return Array(set) }
}
