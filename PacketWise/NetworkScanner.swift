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
        let allTargets = iface.scanTargets
        guard !allTargets.isEmpty else { status = "Subnet too small to scan."; return }

        let selfSymbol = UIDevice.current.userInterfaceIdiom == .pad ? "ipad" : "iphone"
        hosts = [DiscoveredHost(address: iface.address, hostname: UIDevice.current.name,
                                isThisDevice: true, deviceSymbol: selfSymbol)]
        silentCheck = nil
        defer { silentCheck = nil }

        let runID = UUID()
        let started = ContinuousClock.now

        // Pass 1: one ICMP echo per address. Fast, and wakes ARP and the Wi-Fi radio.
        status = "Sweeping \(allTargets.count) addresses (ICMP)…"
        let hits = (try? await ICMPSweep.run(targets: allTargets.map(IPv4.string), run: runID)) ?? []
        for h in hits {
            if let a = IPv4Address.parse(h.address) { add(a, latency: h.rttMs) }
        }
        let icmpTime = ContinuousClock.now - started
        await resolveNames(hosts.filter { $0.hostname == nil }.map(\.address))
        progress = 1
        status = "Found \(hosts.count) device\(hosts.count == 1 ? "" : "s") on \(iface.cidr) by ping in \(Self.secs(icmpTime))"
        if Task.isCancelled { status = "Stopped. " + status; return }

        // Pass 2, in the background: follow-up probes for the addresses that stayed silent, so
        // hosts that ignore ping still turn up. The list is already usable; the banner shows this pass.
        let answered = Set(hits.compactMap { IPv4Address.parse($0.address) })
        let targets = allTargets.filter { !answered.contains($0) }
        let options = self.options
        guard !targets.isEmpty, options.any else {
            if !options.any { status += " · ping only" }
            return
        }
        silentCheck = SilentCheck(methods: options.label, total: targets.count)
        let silentStarted = ContinuousClock.now

        for await (address, hit) in Discovery.checkSilent(targets, options: options, run: runID) {
            silentCheck?.done += 1
            if let hit {
                add(address, latency: hit.rttMs, foundBy: hit.method)
                silentCheck?.found += 1
                Task { await resolveNames([address]) }
            }
        }

        let probesSent = await Courier.shared.takeLog(for: runID).count
        let found = silentCheck?.found ?? 0
        let more = found == 0 ? "no more" : "\(found) more that ignore ping"
        let summary = "Found \(hosts.count) device\(hosts.count == 1 ? "" : "s") on \(iface.cidr) · ping \(Self.secs(icmpTime)), \(options.label) \(more) in \(Self.secs(ContinuousClock.now - silentStarted)) · \(probesSent) probes"
        status = (Task.isCancelled ? "\(options.label) check stopped. " : "") + summary
    }

    private func resolveNames(_ addresses: [UInt32]) async {
        for (a, n) in await ReverseDNS.names(for: addresses) {
            if let i = hosts.firstIndex(where: { $0.address == a }) { hosts[i].hostname = n }
        }
    }

    private static func secs(_ d: Duration) -> String { String(format: "%.1f s", d.inSeconds) }

    private func add(_ ip: UInt32, latency: Double, foundBy: Discovery.Method? = nil) {
        if let i = hosts.firstIndex(where: { $0.address == ip }) {
            hosts[i].latency = latency
        } else {
            hosts.append(DiscoveredHost(address: ip, latency: latency, foundBy: foundBy))
            hosts.sort { $0.address < $1.address }
        }
    }
}
