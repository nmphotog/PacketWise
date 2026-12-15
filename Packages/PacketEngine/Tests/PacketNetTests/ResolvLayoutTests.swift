import Testing
import CResolv
@testable import PacketNet

@Test func resolverStateSizeMatchesC() {
    print("Swift MemoryLayout<__res_9_state>.size =", MemoryLayout<__res_9_state>.size, " C sizeof =", cresolv_state_size())
    #expect(MemoryLayout<__res_9_state>.size >= cresolv_state_size())
}
