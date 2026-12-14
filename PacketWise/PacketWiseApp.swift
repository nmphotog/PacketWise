import SwiftUI
import SwiftData
import PacketStore

@main
struct PacketWiseApp: App {
    private let container: ModelContainer
    @State private var notice: StoreNotice?

    init() {
        let loaded = StoreLoader.load()
        container = loaded.container
        _notice = State(initialValue: loaded.notice)
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
                .alert("Saved data", isPresented: Binding(
                    get: { notice != nil },
                    set: { if !$0 { notice = nil } }
                ), presenting: notice) { _ in
                    Button("OK") {}
                } message: { n in
                    Text(n.message)
                }
        }
        .modelContainer(container)
    }
}
