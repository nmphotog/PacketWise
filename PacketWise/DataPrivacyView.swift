import SwiftUI
import SwiftData
import PacketCore
import PacketNet
import PacketStore

// MARK: - Settings › Data & privacy

struct DataPrivacyView: View {
    @Environment(StoreHost.self) private var store
    @Query private var runs: [Run]
    @Query private var sites: [Site]
    @State private var confirmWipe = false
    @State private var wipeError: String?

    private var storeSize: String {
        guard let url = try? StoreLoader.storeURL() else { return "" }
        let bytes = ["", "-wal", "-shm"].reduce(0) { sum, s in
            sum + ((try? URL(fileURLWithPath: url.path + s).resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)
        }
        return bytes.formatted(.byteCount(style: .file))
    }

    var body: some View {
        Form {
            Section("Stored on this iPhone") {
                LabeledContent("Runs", value: "\(runs.count) · \(storeSize)")
                LabeledContent("Sites", value: "\(sites.count)")
                LabeledContent("Kept for", value: "90 days or the newest 500 runs")
            }
            Section {
                Label("Locked when iPhone is locked", systemImage: "lock.fill")
                Toggle("Include in backups", isOn: Binding(get: { store.includedInBackups }, set: { store.includedInBackups = $0 }))
            } header: {
                Text("Protection")
            } footer: {
                Text("History is encrypted by iOS and can't be read while the phone is locked; that's always on. Include in backups is off unless you turn it on: on, history survives moving to a new phone; off, no network maps go into iCloud or computer backups. Nothing leaves this iPhone unless you export it.")
            }
            Section {
                Button("Wipe all history…", role: .destructive) { confirmWipe = true }
                NavigationLink("How PacketWise erases your data") { ErasePolicyView() }
            }
        }
        .navigationTitle("Data & privacy")
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("Wipe all history?", isPresented: $confirmWipe, titleVisibility: .visible) {
            Button("Wipe all history", role: .destructive) {
                do { try store.wipeAll() } catch { wipeError = error.localizedDescription }
            }
        } message: {
            Text("\(runs.count) runs and \(sites.count) sites will be erased. PacketWise deletes its data file, and iOS destroys that file's encryption key, so it can't be read back from this iPhone. Backups made before now still hold a copy.")
        }
        .alert("Couldn't wipe", isPresented: Binding(get: { wipeError != nil }, set: { if !$0 { wipeError = nil } })) {
            Button("OK") {}
        } message: { Text(wipeError ?? "") }
    }
}

struct ErasePolicyView: View {
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Your history lives in one database file on this iPhone. iOS encrypts it with a key of its own, and while the phone is locked, the file can't be read.")
                Text("**Wipe all history** deletes that file. iOS destroys the file's key with it, so the data can't be read back from this iPhone.")
                Text("**Deleting a site** is erased the same way, right away: PacketWise copies the history you're keeping into a new file and deletes the old one, key and all.")
                Text("**Deleting a run**, and runs removed by the 90-day limit, are erased the same way the next time PacketWise starts.")
                Text("PacketWise doesn't overwrite data to erase it. On flash storage that doesn't work: the storage moves writes around, and the old copy can survive.")
                Text("**What erasing can't reach.** A backup made before you erased. History stays out of backups unless you turn on Include in backups; if you did, older backups keep a copy until they're replaced or deleted. Files you exported and shared are copies outside PacketWise, and erasing history doesn't touch them.")
            }
            .padding(20)
        }
        .navigationTitle("How erasing works")
        .navigationBarTitleDisplayMode(.inline)
    }
}
