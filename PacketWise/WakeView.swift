import SwiftUI
import SwiftData
import PacketCore
import PacketNet
import PacketStore

@Observable @MainActor
final class WakeModel {
    enum Destination: Hashable { case subnet, all, host }

    var mac = ""
    var destination: Destination = .subnet
    var host = ""
    var port: UInt16 = 9
    private(set) var isRunning = false
    private(set) var result: Payload.WakeOutput?
    private(set) var sentTo: String?

    let interface = NetworkInterface.primary()

    var parsedMAC: [UInt8]? { WakeOnLAN.parseMAC(mac) }

    var subnetBroadcast: String? { interface.map { IPv4.string($0.broadcast) } }

    var address: String? {
        switch destination {
        case .subnet: subnetBroadcast
        case .all: "255.255.255.255"
        case .host: IPv4Address.parse(host.trimmingCharacters(in: .whitespaces)).map(IPv4.string)
        }
    }

    var canSend: Bool { !isRunning && parsedMAC != nil && address != nil && interface != nil }

    func send() {
        guard let m = parsedMAC, let to = address, let iface = interface, !isRunning else { return }
        isRunning = true
        result = nil
        let runID = UUID(), started = Date.now, p = port, macText = WakeOnLAN.text(m)
        mac = macText
        Task {
            var out = Payload.WakeOutput(sent: 0, interface: iface.name, error: nil)
            do {
                out.sent = try await WakeSender.send(mac: m, to: to, port: p, interface: iface.name, run: runID)
            } catch {
                out.error = error.localizedDescription
            }
            result = out
            sentTo = "\(to):\(p)"
            isRunning = false
            await RunRecorder.save(tool: .wake, target: macText, startedAt: started, runID: runID, error: out.error,
                                   parameters: Payload.WakeParams(mac: macText, destination: to, port: p, packets: 3), output: out)
        }
    }
}

struct WakeView: View {
    @State private var model = WakeModel()
    @Query(filter: #Predicate<Run> { $0.toolRaw == "wake" || $0.toolRaw == "discovery" },
           sort: \Run.startedAt, order: .reverse) private var past: [Run]

    /// MACs worth offering: ones woken before, then ones Discover saw (NetBIOS answers carry them).
    private var recent: [(mac: String, label: String)] {
        var seen: [String: String] = [:]
        var order: [String] = []
        for r in past.prefix(40) {
            if r.tool == .wake, let m = WakeOnLAN.parseMAC(r.target).map(WakeOnLAN.text), seen[m] == nil {
                seen[m] = ""; order.append(m)
            } else if r.tool == .discovery, let data = r.outputJSON,
                      let o = try? JSONDecoder().decode(Payload.DiscoverOutput.self, from: data) {
                for h in o.hosts {
                    guard let raw = h.mac, let m = WakeOnLAN.parseMAC(raw).map(WakeOnLAN.text), seen[m] == nil else { continue }
                    seen[m] = h.netbiosName ?? h.name ?? h.address; order.append(m)
                }
            }
            if order.count >= 6 { break }
        }
        return order.prefix(6).map { ($0, seen[$0] ?? "") }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                setup
                if let r = model.result { resultCard(r) }
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("Wake")
        .siteChip()
        .navigationBarTitleDisplayMode(.inline)
        .scrollDismissesKeyboard(.interactively)
        .safeAreaInset(edge: .bottom) {
            ActionButton(title: model.isRunning ? "Sending…" : "Wake", disabled: !model.canSend, action: model.send)
        }
        .keyboardDone()
    }

    private var setup: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Text("MAC").font(.footnote).foregroundStyle(.secondary)
                TextField("3C:52:82:1A:9F:04", text: $model.mac)
                    .clearButton($model.mac)
                    .font(.system(.body, design: .monospaced))
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
            }
            .padding(.horizontal, 14)
            .frame(minHeight: 48)
            .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
            if !model.mac.isEmpty && model.parsedMAC == nil {
                Text("Not a MAC address a network card can have.").font(.caption).foregroundStyle(.orange)
            }
            if !recent.isEmpty {
                FlowLayout(spacing: 8) {
                    ForEach(recent, id: \.mac) { r in
                        Chip(r.label.isEmpty ? r.mac : "\(r.label) · \(r.mac)", font: .footnote.monospaced(), isOn: model.parsedMAC.map(WakeOnLAN.text) == r.mac) {
                            model.mac = r.mac
                        }
                    }
                }
            }

            Text("Send to").font(.footnote).foregroundStyle(.secondary)
            FlowLayout(spacing: 8) {
                Chip("This subnet" + (model.subnetBroadcast.map { " · \($0)" } ?? ""), font: .footnote.monospaced(), isOn: model.destination == .subnet) { model.destination = .subnet }
                Chip("255.255.255.255", font: .footnote.monospaced(), isOn: model.destination == .all) { model.destination = .all }
                Chip("Host IP…", font: .footnote.monospaced(), isOn: model.destination == .host) { model.destination = .host }
            }
            if model.destination != .host {
                Text("Broadcast needs Apple's multicast entitlement, which PacketWise is still waiting on. Until it arrives iOS may refuse the send; a host IP works now.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if model.destination == .host {
                TextField("IPv4 address", text: $model.host)
                    .font(.system(.body, design: .monospaced))
                    .keyboardType(.decimalPad)
                    .padding(.horizontal, 14).frame(minHeight: 48)
                    .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14))
                Text("For a router set up to forward Wake-on-LAN to a sleeping machine.").font(.caption).foregroundStyle(.secondary)
            }
            Text("UDP port").font(.footnote).foregroundStyle(.secondary)
            FlowLayout(spacing: 8) {
                Chip("9", font: .footnote.monospaced(), isOn: model.port == 9) { model.port = 9 }
                Chip("7", font: .footnote.monospaced(), isOn: model.port == 7) { model.port = 7 }
            }
            if model.interface == nil {
                Text("Join Wi-Fi or plug in Ethernet: Wake only goes out on a local network.").font(.caption).foregroundStyle(.orange)
            }
        }
        .card()
        .disabled(model.isRunning)
    }

    private func resultCard(_ r: Payload.WakeOutput) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if let e = r.error {
                Text(e).font(.footnote).foregroundStyle(.orange)
            } else {
                Text("Sent").font(.subheadline.weight(.bold)).foregroundStyle(.green)
                LabeledContent("Packets", value: "\(r.sent) × \(WakeOnLAN.packetBytes) bytes")
                if let to = model.sentTo { LabeledContent("To", value: to) }
                if let i = r.interface { LabeledContent("Interface", value: i) }
                Text("Wake-on-LAN has no reply, so PacketWise can't tell you it worked. Give the machine half a minute, then ping it.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
        .font(.subheadline)
        .frame(maxWidth: .infinity, alignment: .leading)
        .card()
    }

}

// MARK: - Saved runs

extension SavedRunKind {
    static let wake = SavedRunKind(
        kind: .wake, tool: .wake,
        summary: { _, data in
            guard let o = try? JSONDecoder().decode(Payload.WakeOutput.self, from: data) else { return nil }
            return o.error == nil ? "\(o.sent) magic packet\(o.sent == 1 ? "" : "s") sent" : nil
        },
        tables: [CSVTable(name: "wake", columns: ExportColumns.wake) { id, run, data in
            let d = JSONDecoder()
            guard let o = try? d.decode(Payload.WakeOutput.self, from: data),
                  let p = try? d.decode(Payload.WakeParams.self, from: run.parametersJSON) else { return [] }
            return [[id, p.mac, p.destination, "\(p.port)", "\(o.sent)", o.interface ?? "", o.error ?? ""]]
        }])
}
