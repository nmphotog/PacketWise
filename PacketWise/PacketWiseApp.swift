import SwiftUI
import SwiftData
import PacketStore

@main
struct PacketWiseApp: App {
    @State private var store = StoreHost()

    var body: some Scene {
        WindowGroup {
            RootView()
                .id(store.generation)          // after a wipe or erase, every screen rebuilds on the new store
                .environment(store)
                .modelContainer(store.container)
                .onAppear { RunRecorder.host = store }
                .alert("Saved data", isPresented: Binding(
                    get: { store.notice != nil },
                    set: { if !$0 { store.notice = nil } }
                ), presenting: store.notice) { _ in
                    Button("OK") {}
                } message: { n in
                    Text(n.message)
                }
        }
    }
}
