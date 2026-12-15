import Foundation

// MARK: - Courier: every packet goes through one door (DESIGN_V1.md §2)
//
// 1. Politeness: one app-wide limit on concurrent operations and on packets per second,
//    shared by every tool at once.
// 2. Activity log: an entry is recorded for each send, per run. Because this is the only door,
//    the log is complete by construction.
// 3. Clock: `send` runs the operation only after the permit is granted, so a probe that starts
//    its timer inside the operation never counts queue time as latency.
// 4. Cancellation: a cancelled task waiting for a permit sends nothing and logs nothing.

public struct Politeness: Sendable, Equatable {
    public var maxConcurrent: Int
    public var packetsPerSecond: Double

    public init(maxConcurrent: Int, packetsPerSecond: Double) {
        self.maxConcurrent = max(1, maxConcurrent)
        self.packetsPerSecond = max(1, packetsPerSecond)
    }

    /// Owner decision 2026-12-14.
    public static let standard = Politeness(maxConcurrent: 32, packetsPerSecond: 100)
    /// Opt-in, clearly marked in the UI. Numbers are placeholders until decided.
    public static let lab = Politeness(maxConcurrent: 128, packetsPerSecond: 1000)
}

public struct ActivityEntry: Codable, Sendable, Equatable {
    public enum Proto: String, Codable, Sendable { case tcp, udp, icmp, icmpv6, dns, tls, http, mdns }

    public var time: Date
    public var proto: Proto
    public var destination: String
    public var port: UInt16?
    public var bytes: Int
    public var note: String?

    public init(proto: Proto, destination: String, port: UInt16? = nil, bytes: Int = 0, note: String? = nil) {
        self.time = Date(); self.proto = proto; self.destination = destination
        self.port = port; self.bytes = bytes; self.note = note
    }
}

public actor Courier {
    /// The app-wide door. Every tool uses this one so the limits are shared.
    public static let shared = Courier()

    public private(set) var politeness: Politeness

    private let clock = ContinuousClock()
    private var nextSlot: ContinuousClock.Instant
    private var inFlight = 0
    private var waiters: [(id: UUID, continuation: CheckedContinuation<Void, Error>)] = []
    private var logs: [UUID: [ActivityEntry]] = [:]

    public init(politeness: Politeness = .standard) {
        self.politeness = politeness
        self.nextSlot = clock.now
    }

    public func setPoliteness(_ p: Politeness) {
        politeness = p
        wakeWaiters()
    }

    /// Waits for a permit (concurrency, then rate), records `entry` under `run`, then runs `operation`.
    public func send<T: Sendable>(_ entry: ActivityEntry, run: UUID,
                                  _ operation: @Sendable () async throws -> T) async throws -> T {
        try await acquire()
        defer { release() }
        try await pace()
        try Task.checkCancellation()

        var e = entry
        e.time = Date()
        logs[run, default: []].append(e)
        return try await operation()
    }

    /// Records an entry with no permit: for traffic the system sends on a tool's behalf, such as a
    /// followed HTTP redirect, so the log still shows every destination.
    public func note(_ entry: ActivityEntry, run: UUID) {
        var e = entry
        e.time = Date()
        logs[run, default: []].append(e)
    }

    /// Returns a run's log and forgets it.
    public func takeLog(for run: UUID) -> [ActivityEntry] {
        logs.removeValue(forKey: run) ?? []
    }

    // MARK: Concurrency permits

    private func acquire() async throws {
        if inFlight < politeness.maxConcurrent && waiters.isEmpty {
            inFlight += 1
            return
        }
        let id = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
                if Task.isCancelled { c.resume(throwing: CancellationError()); return }
                waiters.append((id, c))
            }
        } onCancel: {
            Task { await self.cancelWaiter(id) }
        }
    }

    private func cancelWaiter(_ id: UUID) {
        guard let i = waiters.firstIndex(where: { $0.id == id }) else { return }
        waiters.remove(at: i).continuation.resume(throwing: CancellationError())
    }

    private func release() {
        inFlight -= 1
        wakeWaiters()
    }

    private func wakeWaiters() {
        while inFlight < politeness.maxConcurrent, !waiters.isEmpty {
            inFlight += 1
            waiters.removeFirst().continuation.resume()
        }
    }

    // MARK: Rate (evenly spaced slots; each caller reserves its slot before sleeping)

    private func pace() async throws {
        let interval = Duration.seconds(1.0 / politeness.packetsPerSecond)
        let now = clock.now
        let slot = max(nextSlot, now)
        nextSlot = slot + interval
        if slot > now { try await clock.sleep(until: slot) }
    }
}

// MARK: - Activity log storage: newline-delimited JSON, zlib-compressed (one blob per run)

public enum ActivityLogCodec {
    public static func encode(_ entries: [ActivityEntry]) throws -> Data {
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        enc.outputFormatting = [.sortedKeys]
        var ndjson = Data()
        for e in entries {
            ndjson.append(try enc.encode(e))
            ndjson.append(0x0A)
        }
        return try (ndjson as NSData).compressed(using: .zlib) as Data
    }

    public static func decode(_ data: Data) throws -> [ActivityEntry] {
        let raw = try (data as NSData).decompressed(using: .zlib) as Data
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        return try raw.split(separator: 0x0A).map { try dec.decode(ActivityEntry.self, from: Data($0)) }
    }
}
