import Foundation
import Testing
import PacketCore

/// iOS refuses to browse service types missing from NSBonjourServices, silently. Keep the app's
/// Info.plist and the catalog in step.
@Test func infoPlistListsEveryCatalogType() throws {
    let plist = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("PacketWise/Info.plist")
    let dict = try #require(PropertyListSerialization.propertyList(from: Data(contentsOf: plist), format: nil) as? [String: Any])
    let listed = try #require(dict["NSBonjourServices"] as? [String])
    #expect(Set(listed) == Set(BonjourCatalog.types))
}
