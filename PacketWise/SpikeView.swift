#if DEBUG
import SwiftUI
import UIKit
import PacketNet

/// Debug-only screen for the feasibility spike. Not in release builds; delete with FeasibilitySpike.swift.
struct SpikeView: View {
    @State private var gateway: String
    @State private var outside = "1.1.1.1"
    @State private var capture: String
    @State private var results: [SpikeResult] = []
    @State private var running = false

    init(defaultGateway: String) {
        _gateway = State(initialValue: defaultGateway)
        _capture = State(initialValue: defaultGateway)
    }

    var body: some View {
        Form {
            Section("Targets") {
                LabeledContent("Gateway") { TextField("192.168.0.1", text: $gateway).clearButton($gateway).multilineTextAlignment(.trailing) }
                LabeledContent("Outside host") { TextField("1.1.1.1", text: $outside).clearButton($outside).multilineTextAlignment(.trailing) }
                LabeledContent("DSCP capture host") { TextField("your Mac's IP", text: $capture).clearButton($capture).multilineTextAlignment(.trailing) }
            }
            .keyboardType(.numbersAndPunctuation)
            .autocorrectionDisabled()

            Section {
                Button(running ? "Running… (about 15 s)" : "Run spike") { run() }
                    .disabled(running)
                if !results.isEmpty {
                    Button("Copy results") { UIPasteboard.general.string = report }
                }
            }

            ForEach(results) { r in
                Section(r.name) {
                    Text(r.verdict.rawValue).bold()
                    Text(r.detail).font(.callout.monospaced()).textSelection(.enabled)
                }
            }
        }
        .navigationTitle("Feasibility spike")
    }

    private var report: String {
        results.map { "\($0.name): \($0.verdict.rawValue)\n  \($0.detail)" }.joined(separator: "\n")
    }

    private func run() {
        running = true
        results = []
        let g = gateway, o = outside, c = capture
        Task {
            results = await FeasibilitySpike.runAll(gateway: g, outside: o, captureHost: c)
            running = false
        }
    }
}
#endif
