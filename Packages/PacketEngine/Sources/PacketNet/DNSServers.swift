import Foundation
import Darwin
import CResolv

/// The DNS servers the system resolver is using (libresolv).
enum DNSServers {
    static func current() -> [String] {
        // Heap-allocate the resolver state zeroed, as res_ninit expects.
        let state = UnsafeMutablePointer<__res_9_state>.allocate(capacity: 1)
        defer { state.deallocate() }
        memset(state, 0, MemoryLayout<__res_9_state>.size)
        guard res_9_ninit(state) == 0 else { return [] }
        defer { res_9_ndestroy(state) }

        var servers = [res_9_sockaddr_union](repeating: res_9_sockaddr_union(), count: 8)
        let count = Int(res_9_getservers(state, &servers, Int32(servers.count)))
        guard count > 0 else { return [] }

        var out: [String] = []
        for i in 0..<min(count, servers.count) {
            var s = servers[i]
            let family = withUnsafePointer(to: &s) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { $0.pointee.sa_family } }
            var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            if family == sa_family_t(AF_INET) {
                var a = s.sin.sin_addr
                inet_ntop(AF_INET, &a, &text, socklen_t(text.count))
            } else if family == sa_family_t(AF_INET6) {
                var a = s.sin6.sin6_addr
                inet_ntop(AF_INET6, &a, &text, socklen_t(text.count))
            } else { continue }
            let str = String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            if !str.isEmpty && !out.contains(str) { out.append(str) }
        }
        return out
    }
}
