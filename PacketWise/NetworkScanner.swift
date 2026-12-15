import Foundation
import Network
import Darwin
import UIKit
import PacketCore
import PacketNet
import PacketStore

// MARK: - Host model

struct DiscoveredHost: Identifiable, Hashable {
    let address: UInt32
    var hostname: String?
    var latency: Double?
    /// The ping reply's TTL: a free first guess at what the host is (no extra packets).
    var ttl: Int?
    var isThisDevice = false
    /// Set when the host ignored ping and only TCP, UDP or Bonjour found it (a firewall), which is worth knowing.
    var foundBy: Discovery.Method?
    var deviceSymbol = "desktopcomputer"
    /// Bonjour instance name ("Office Printer") and the service types it advertises, best first.
    var bonjourName: String?
    var services: [String] = []
    /// From a NetBIOS node status reply (Windows, Samba).
    var netbiosName: String?
    var workgroup: String?
    var mac: String?

    var id: UInt32 { address }
    var ip: String { IPv4.string(address) }
    var displayName: String {
        if let bonjourName { return bonjourName }
        if let netbiosName { return netbiosName }
        if let hostname { return hostname }
        if isThisDevice { return "This Device" }
        return "Unknown"
    }
    var symbol: String { deviceSymbol }
    var hasName: Bool { bonjourName != nil || netbiosName != nil || hostname != nil }

    /// The second line: what the device offers and how else it's known.
    var details: String? {
        var parts = Array(BonjourCatalog.labels(for: services).prefix(3))
        if !isThisDevice, let ttl, let g = TTLHint.guess(ttl) { parts.append("TTL \(ttl) · \(g.short)") }
        if let workgroup { parts.append(workgroup) }
        if let mac { parts.append(mac) }
        if let hostname, hostname != displayName { parts.append(hostname) }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }
}

// MARK: - Scanner

@Observable @MainActor
final class ScannerModel {
    private(set) var hosts: [DiscoveredHost] = []
    private(set) var isScanning = false
    private(set) var progress = 0.0
    private(set) var status = "Ready"
    private(set) var interface: NetworkInterface?
    /// The background pass over addresses that didn't answer ping.
    private(set) var silentCheck: SilentCheck?

    struct SilentCheck: Equatable {
        var methods: String
        var total: Int
        var done = 0
        var found = 0
    }

    private var task: Task<Void, Never>?
    private var networkChanged = false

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
            status = NetworkInterface.ipv6OnlyLocal()
                ? "This network has IPv6 only. Discover scans IPv4 subnets for now."
                : "Connect to Wi-Fi or Ethernet to scan your network."
            return
        }
        interface = iface
        hosts = []
        progress = 0
        isScanning = true
        let runID = UUID(), started = Date.now
        takenLog = nil
        task = Task {
            // A denied Local Network permission makes every probe fail quietly; say so instead of finding nothing.
            if await LocalNetworkState.shared.check() {
                status = "Local Network access is off for PacketWise. Turn it on in Settings to scan."
                isScanning = false
                return
            }
            // If the network changes mid-scan, stop: the rest of the sweep belongs to a network we've left.
            networkChanged = false
            let watcher = Task {
                for await _ in NetworkChanges.stream().dropFirst() {
                    if NetworkInterface.primary()?.address != iface.address {
                        self.networkChanged = true
                        self.task?.cancel()
                        return
                    }
                }
            }
            await run(iface, runID)
            watcher.cancel()
            if networkChanged { status = "Stopped: the network changed during the scan. Scan again on the new network." }
            isScanning = false
            record(iface, runID, started, cancelled: Task.isCancelled)
        }
    }

    /// Awaitable scan for pull-to-refresh.
    func refresh() async {
        if isScanning { return }
        start()
        await task?.value
    }

    private var takenLog: [ActivityEntry]?

    private func record(_ iface: NetworkInterface, _ runID: UUID, _ started: Date, cancelled: Bool) {
        let found = hosts.map { h in
            Payload.DiscoverHost(address: h.ip, name: h.hostname, bonjourName: h.bonjourName, netbiosName: h.netbiosName,
                                 workgroup: h.workgroup, mac: h.mac, services: h.services, latencyMs: h.latency,
                                 foundBy: h.foundBy?.rawValue ?? (h.isThisDevice ? nil : "ICMP"), thisDevice: h.isThisDevice, ttl: h.ttl)
        }
        let observations = hosts.filter { !$0.isThisDevice }.map { h in
            var names: [HostName] = []
            if let n = h.bonjourName { names.append(.init(name: n, source: .bonjour)) }
            if let n = h.netbiosName { names.append(.init(name: n, source: .netbios)) }
            if let n = h.hostname { names.append(.init(name: n, source: .dns)) }
            return HostObservation(address: h.ip, family: 4, names: names, services: h.services, latencyMs: h.latency)
        }
        let params = Payload.DiscoverParams(subnet: iface.cidr, followUp: options.any ? options.label : "none")
        let out = Payload.DiscoverOutput(hosts: found, summary: status)
        let log = takenLog
        Task { await RunRecorder.save(tool: .discovery, target: iface.cidr, startedAt: started, runID: runID, cancelled: cancelled,
                                      parameters: params, output: out, log: log, hosts: observations) }
    }

    private func run(_ iface: NetworkInterface, _ runID: UUID) async {
        let allTargets = iface.scanTargets
        guard !allTargets.isEmpty else { status = "Subnet too small to scan."; return }

        let selfSymbol = UIDevice.current.userInterfaceIdiom == .pad ? "ipad" : "iphone"
        hosts = [DiscoveredHost(address: iface.address, hostname: UIDevice.current.name,
                                isThisDevice: true, deviceSymbol: selfSymbol)]
        silentCheck = nil
        defer { silentCheck = nil }

        let started = ContinuousClock.now

        // Pass 1: one ICMP echo per address. Fast, and wakes ARP and the Wi-Fi radio.
        status = "Sweeping \(allTargets.count) addresses (ICMP)…"
        let hits = (try? await ICMPSweep.run(targets: allTargets.map(IPv4.string), interface: iface.name, run: runID)) ?? []
        for h in hits {
            if let a = IPv4Address.parse(h.address) { add(a, latency: h.rttMs, ttl: h.ttl) }
        }
        let icmpTime = ContinuousClock.now - started
        await resolveNames(hosts.filter { $0.hostname == nil }.map(\.address))
        progress = 1
        status = "Found \(hosts.count) device\(hosts.count == 1 ? "" : "s") on \(iface.cidr) by ping in \(Self.secs(icmpTime))"
        if Task.isCancelled { status = "Stopped. " + status; return }

        // Names devices give themselves: Bonjour (mDNS) and NetBIOS, asked together (~3 s).
        // Bonjour can also turn up devices that ignored ping.
        let pingStatus = status
        status = "Asking for Bonjour and NetBIOS names…"
        await lookUpNames(for: hosts.filter { !$0.isThisDevice }.map(\.address), in: Set(allTargets), interface: iface.name, run: runID)
        status = pingStatus
        if Task.isCancelled { status = "Stopped. " + status; return }

        // Pass 2, in the background: follow-up probes for the addresses that stayed silent, so
        // hosts that ignore ping still turn up. The list is already usable; the banner shows this pass.
        let answered = Set(hosts.map(\.address))
        let targets = allTargets.filter { !answered.contains($0) }
        let options = self.options
        guard !targets.isEmpty, options.any else {
            if !options.any { status += " · ping only" }
            return
        }
        silentCheck = SilentCheck(methods: options.label, total: targets.count)
        let silentStarted = ContinuousClock.now

        for await (address, hit) in Discovery.checkSilent(targets, options: options, run: runID, interface: iface.name) {
            silentCheck?.done += 1
            if let hit {
                add(address, latency: hit.rttMs, foundBy: hit.method)
                silentCheck?.found += 1
                Task {
                    await resolveNames([address])
                    await applyNetBIOS([address], interface: iface.name, run: runID)
                }
            }
        }

        let log = await Courier.shared.takeLog(for: runID)
        takenLog = log
        let probesSent = log.count
        let found = silentCheck?.found ?? 0
        let more = found == 0 ? "no more" : "\(found) more that ignore ping"
        let summary = "Found \(hosts.count) device\(hosts.count == 1 ? "" : "s") on \(iface.cidr) · ping \(Self.secs(icmpTime)), \(options.label) \(more) in \(Self.secs(ContinuousClock.now - silentStarted)) · \(probesSent) probes"
        status = (Task.isCancelled ? "\(options.label) check stopped. " : "") + summary
    }

    private func lookUpNames(for addresses: [UInt32], in subnet: Set<UInt32>, interface: String, run: UUID) async {
        async let bonjour = Bonjour.discover(run: run)
        async let netbios: Void = applyNetBIOS(addresses, interface: interface, run: run)
        let services = await bonjour
        _ = await netbios

        var byAddress: [UInt32: [BonjourService]] = [:]
        for s in services {
            guard let text = s.address, let a = IPv4Address.parse(text), subnet.contains(a) else { continue }
            byAddress[a, default: []].append(s)
        }
        var newOnes: [UInt32] = []
        for (a, list) in byAddress {
            let ranked = list.sorted { (BonjourCatalog.entry(for: $0.type)?.rank ?? 0) > (BonjourCatalog.entry(for: $1.type)?.rank ?? 0) }
            if hosts.firstIndex(where: { $0.address == a }) == nil {
                hosts.append(DiscoveredHost(address: a, foundBy: .bonjour))
                hosts.sort { $0.address < $1.address }
                newOnes.append(a)
            }
            guard let i = hosts.firstIndex(where: { $0.address == a }) else { continue }
            hosts[i].bonjourName = ranked.first.map { UntrustedText.display($0.name) }
            var seen = Set<String>()
            hosts[i].services = ranked.map { $0.type.hasSuffix(".") ? String($0.type.dropLast()) : $0.type }.filter { seen.insert($0).inserted }
            if let symbol = BonjourCatalog.symbol(for: hosts[i].services) { hosts[i].deviceSymbol = symbol }
        }
        if !newOnes.isEmpty {
            await resolveNames(newOnes)
            await applyNetBIOS(newOnes, interface: interface, run: run)
        }
    }

    private func applyNetBIOS(_ addresses: [UInt32], interface: String, run: UUID) async {
        for (ip, s) in await NetBIOS.statuses(of: addresses.map(IPv4.string), interface: interface, run: run) {
            guard let a = IPv4Address.parse(ip), let i = hosts.firstIndex(where: { $0.address == a }) else { continue }
            hosts[i].netbiosName = s.computerName
            hosts[i].workgroup = s.workgroup
            hosts[i].mac = s.mac
        }
    }

    private func resolveNames(_ addresses: [UInt32]) async {
        for (a, n) in await ReverseDNS.names(for: addresses) {
            if let i = hosts.firstIndex(where: { $0.address == a }) { hosts[i].hostname = n }
        }
    }

    private static func secs(_ d: Duration) -> String { String(format: "%.1f s", d.inSeconds) }

    private func add(_ ip: UInt32, latency: Double, foundBy: Discovery.Method? = nil, ttl: Int? = nil) {
        if let i = hosts.firstIndex(where: { $0.address == ip }) {
            hosts[i].latency = latency
            if let ttl { hosts[i].ttl = ttl }
        } else {
            hosts.append(DiscoveredHost(address: ip, latency: latency, ttl: ttl, foundBy: foundBy))
            hosts.sort { $0.address < $1.address }
        }
    }
}
