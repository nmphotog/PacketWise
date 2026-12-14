import Foundation
import Network
import Darwin
import UIKit
import PacketCore
import PacketNet

// MARK: - Host model

struct DiscoveredHost: Identifiable, Hashable {
    let address: UInt32
    var hostname: String?
    var latency: Double?
    var isThisDevice = false
    /// Set when the host ignored ping and only TCP or UDP found it (a firewall), which is worth knowing.
    var foundBy: Discovery.Method?
    var deviceSymbol = "desktopcomputer"

    var id: UInt32 { address }
    var ip: String { IPv4.string(address) }
    var displayName: String {
        if let hostname { return hostname }
        if isThisDevice { return "This Device" }
        return "Unknown"
    }
    var symbol: String { deviceSymbol }
}

// MARK: - Discovery probing (through the Courier)

enum Discovery {
    /// iOS can't read the ARP table, so discovery relies on these probes.
    /// A host is alive if any port accepts OR actively refuses; the first answer stops the rest.
    static let ports: [UInt16] = [80, 443, 22, 445, 139, 548, 62078, 5000, 7000, 8080]
    static let timeout: Duration = .seconds(1)

    enum Method: String, Sendable { case tcp = "TCP", udp = "UDP" }

    /// Which follow-up probes run on addresses that ignored ping.
    struct Options: Sendable, Equatable {
        var tcp = true
        var udp = false
        var any: Bool { tcp || udp }
        var label: String {
            switch (tcp, udp) {
            case (true, true): "TCP + UDP"
            case (true, false): "TCP"
            case (false, true): "UDP"
            case (false, false): "none"
            }
        }
    }

    /// Best round-trip time in ms and the method that got it, or nil if nothing answered.
    /// TCP: any port that accepts or resets. UDP: one datagram to 33434 that draws ICMP port unreachable.
    static func isAlive(_ ip: String, options: Options, run: UUID) async -> (Double, Method)? {
        await withTaskGroup(of: (Duration, Method)?.self) { group in
            if options.udp {
                group.addTask {
                    let r = try? await Courier.shared.send(ActivityEntry(proto: .udp, destination: ip, port: UDPProbe.defaultPort), run: run) {
                        await UDPProbe.probe(host: ip, timeout: timeout)
                    }
                    guard let r, r.isAlive, let rtt = r.rtt else { return nil }
                    return (rtt, .udp)
                }
            }
            if options.tcp {
                for port in ports {
                    group.addTask {
                        let r = try? await Courier.shared.send(ActivityEntry(proto: .tcp, destination: ip, port: port), run: run) {
                            await TCPProbe.connect(host: ip, port: port, timeout: timeout)
                        }
                        guard let r, r.isAlive, let rtt = r.rtt else { return nil }
                        return (rtt, .tcp)
                    }
                }
            }
            for await result in group {
                if let (rtt, method) = result {
                    group.cancelAll()   // queued probes for this host never get sent
                    return (Double(rtt.components.attoseconds) / 1e15 + Double(rtt.components.seconds) * 1000, method)
                }
            }
            return nil
        }
    }
}

// MARK: - Name lookup

enum Resolver {
    static func reverseDNS(_ ip: UInt32) -> String? {
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_addr.s_addr = ip.bigEndian
        var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let rc = withUnsafePointer(to: &sin) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getnameinfo($0, socklen_t(MemoryLayout<sockaddr_in>.size),
                            &buf, socklen_t(buf.count), nil, 0, NI_NAMEREQD)
            }
        }
        guard rc == 0 else { return nil }
        let name = String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return name.hasSuffix(".") ? String(name.dropLast()) : name
    }
}

// MARK: - Scanner

@MainActor
final class ScannerModel: ObservableObject {
    @Published private(set) var hosts: [DiscoveredHost] = []
    @Published private(set) var isScanning = false
    @Published private(set) var progress = 0.0
    @Published private(set) var status = "Ready"
    @Published private(set) var interface: NetworkInterface?
    /// The background TCP pass over addresses that didn't answer ping.
    @Published private(set) var silentCheck: SilentCheck?

    struct SilentCheck: Equatable {
        var methods: String
        var total: Int
        var done = 0
        var found = 0
    }

    private var task: Task<Void, Never>?
    private let maxConcurrentHosts = 16

    func toggle() { isScanning ? stop() : start() }

    func stop() {
        task?.cancel()
        status = "Stopping…"
    }

    /// Follow-up probes for the next scan (Advanced on the Discover screen).
    var options = Discovery.Options()

    func start() {
        guard !isScanning else { return }
        guard let iface = NetworkInterface.primary() else {
            status = "Connect to Wi-Fi to scan your network."
            return
        }
        interface = iface
        hosts = []
        progress = 0
        isScanning = true
        task = Task {
            await run(iface)
            isScanning = false
        }
    }

    /// Awaitable scan for pull-to-refresh.
    func refresh() async {
        if isScanning { return }
        start()
        await task?.value
    }

    private func run(_ iface: NetworkInterface) async {
        // Large subnets (bigger than /22) are limited to this device's /24.
        var first = iface.network &+ 1
        var last = iface.broadcast &- 1
        if iface.prefixLength < 22 {
            let base = iface.address & 0xFFFF_FF00
            first = base + 1
            last = base + 254
        }
        guard first <= last else { status = "Subnet too small to scan."; return }

        let selfSymbol = UIDevice.current.userInterfaceIdiom == .pad ? "ipad" : "iphone"
        hosts = [DiscoveredHost(address: iface.address, hostname: UIDevice.current.name,
                                isThisDevice: true, deviceSymbol: selfSymbol)]
        silentCheck = nil
        defer { silentCheck = nil }

        let allTargets = Array(first...last).filter { $0 != iface.address }
        let runID = UUID()
        let started = ContinuousClock.now

        // Pass 1: one ICMP echo per address. Fast, and wakes ARP and the Wi-Fi radio.
        status = "Sweeping \(allTargets.count) addresses (ICMP)…"
        let hits = (try? await ICMPSweep.run(targets: allTargets.map(IPv4.string), run: runID)) ?? []
        for h in hits {
            if let a = Self.parseIPv4(h.address) { add(a, latency: h.rttMs) }
        }
        let icmpTime = ContinuousClock.now - started
        await resolveNames(hosts.filter { $0.hostname == nil }.map(\.address))
        progress = 1
        status = "Found \(hosts.count) device\(hosts.count == 1 ? "" : "s") on \(iface.cidr) by ping in \(Self.secs(icmpTime))"
        if Task.isCancelled { status = "Stopped. " + status; return }

        // Pass 2, in the background: TCP probes for the addresses that stayed silent, so hosts
        // that ignore ping still turn up. The list is already usable; the banner shows this pass.
        let answered = Set(hits.compactMap { Self.parseIPv4($0.address) })
        let targets = allTargets.filter { !answered.contains($0) }
        let options = self.options
        guard !targets.isEmpty, options.any else {
            if !options.any { status += " · ping only" }
            return
        }
        silentCheck = SilentCheck(methods: options.label, total: targets.count)
        let tcpStarted = ContinuousClock.now

        await withTaskGroup(of: (UInt32, (Double, Discovery.Method)?).self) { group in
            var it = targets.makeIterator()
            for _ in 0..<maxConcurrentHosts {
                guard let t = it.next() else { break }
                group.addTask { (t, await Discovery.isAlive(IPv4.string(t), options: options, run: runID)) }
            }
            while let result = await group.next() {
                silentCheck?.done += 1
                if let (latency, method) = result.1 {
                    add(result.0, latency: latency, foundBy: method)
                    silentCheck?.found += 1
                    let a = result.0
                    Task { await resolveNames([a]) }
                }
                if Task.isCancelled { continue } // drain without adding more work
                if let t = it.next() {
                    group.addTask { (t, await Discovery.isAlive(IPv4.string(t), options: options, run: runID)) }
                }
            }
        }

        let probesSent = await Courier.shared.takeLog(for: runID).count
        let foundByTCP = silentCheck?.found ?? 0
        let more = foundByTCP == 0 ? "no more" : "\(foundByTCP) more that ignore ping"
        let summary = "Found \(hosts.count) device\(hosts.count == 1 ? "" : "s") on \(iface.cidr) · ping \(Self.secs(icmpTime)), \(options.label) \(more) in \(Self.secs(ContinuousClock.now - tcpStarted)) · \(probesSent) probes"
        status = (Task.isCancelled ? "\(options.label) check stopped. " : "") + summary
    }

    private func resolveNames(_ addresses: [UInt32]) async {
        let names = await withTaskGroup(of: (UInt32, String?).self) { group -> [UInt32: String] in
            for a in addresses { group.addTask { (a, Resolver.reverseDNS(a)) } }
            var d: [UInt32: String] = [:]
            for await r in group { if let n = r.1 { d[r.0] = n } }
            return d
        }
        for (a, n) in names {
            if let i = hosts.firstIndex(where: { $0.address == a }) { hosts[i].hostname = n }
        }
    }

    private static func secs(_ d: Duration) -> String {
        String(format: "%.1f s", Double(d.components.seconds) + Double(d.components.attoseconds) / 1e18)
    }

    private static func parseIPv4(_ text: String) -> UInt32? {
        let parts = text.split(separator: ".").compactMap { UInt32($0) }
        guard parts.count == 4, parts.allSatisfy({ $0 < 256 }) else { return nil }
        return parts[0] << 24 | parts[1] << 16 | parts[2] << 8 | parts[3]
    }

    private func add(_ ip: UInt32, latency: Double, foundBy: Discovery.Method? = nil) {
        if let i = hosts.firstIndex(where: { $0.address == ip }) {
            hosts[i].latency = latency
        } else {
            hosts.append(DiscoveredHost(address: ip, latency: latency, foundBy: foundBy))
            hosts.sort { $0.address < $1.address }
        }
    }
}
