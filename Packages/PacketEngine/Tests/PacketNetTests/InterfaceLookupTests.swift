import Testing
@testable import PacketNet
import PacketCore

@Test func primaryInterfaceIsSane() {
    // May be nil on a machine with no en* IPv4 address; when present it must be a real, non-link-local address.
    if let i = NetworkInterface.primary() {
        #expect(i.name.hasPrefix("en"))
        #expect(i.address >> 16 != 0xA9FE)
        #expect(i.prefixLength > 0)
    }
}
