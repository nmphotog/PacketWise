// swift-tools-version: 6.0
// PacketEngine: the app's engine, kept free of SwiftUI and SwiftData so a future Mac app reuses it as-is.
//   PacketCore — pure types and math (no networking). Tested on macOS in seconds.
//   PacketNet  — anything that touches the system's network stack.
//   PacketStore — the SwiftData schema and store loader (no SwiftUI), shared with a future Mac app.
import PackageDescription

let package = Package(
    name: "PacketEngine",
    platforms: [.iOS("26.0"), .macOS("15.0")],
    products: [
        .library(name: "PacketCore", targets: ["PacketCore"]),
        .library(name: "PacketNet", targets: ["PacketNet"]),
        .library(name: "PacketStore", targets: ["PacketStore"]),
    ],
    targets: [
        .target(name: "PacketCore"),
        .target(name: "CResolv", linkerSettings: [.linkedLibrary("resolv")]),
        .target(name: "PacketNet", dependencies: ["PacketCore", "CResolv"]),
        .target(name: "PacketStore"),
        .testTarget(name: "PacketCoreTests", dependencies: ["PacketCore"]),
        .testTarget(name: "PacketNetTests", dependencies: ["PacketNet"]),
        .testTarget(name: "PacketStoreTests", dependencies: ["PacketStore"]),
    ]
)
