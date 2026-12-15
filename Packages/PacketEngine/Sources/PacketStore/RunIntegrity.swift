import Foundation
import CryptoKit

/// A run's SHA-256: taken when the run finishes, checked whenever it's opened or exported.
///
/// The digest covers what the run *was*: tool, target, start time, parameters, results and
/// activity log. Each field is tagged and length-prefixed, so no two different runs can be
/// arranged into the same bytes. Notes and the site it's filed under are deliberately left
/// out: those are the user's annotations, and they're meant to change.
public enum RunIntegrity {
    public enum Status: Equatable, Sendable { case unsealed, matches, mismatch }

    public static func digest(_ run: Run) -> String {
        digest(tool: run.toolRaw, target: run.target, startedAt: run.startedAt,
               parameters: run.parametersJSON, output: run.outputJSON, activityLog: run.activityLog)
    }

    public static func digest(tool: String, target: String, startedAt: Date,
                              parameters: Data, output: Data?, activityLog: Data?) -> String {
        var h = SHA256()
        func field(_ tag: UInt8, _ bytes: Data?) {
            h.update(data: Data([tag]))
            guard let bytes else { h.update(data: Data([0])); return }   // absent differs from empty
            h.update(data: Data([1]))
            var n = UInt64(bytes.count).bigEndian
            h.update(data: Data(bytes: &n, count: 8))
            h.update(data: bytes)
        }
        var t = startedAt.timeIntervalSince1970.bitPattern.bigEndian
        field(1, Data(tool.utf8))
        field(2, Data(target.utf8))
        field(3, Data(bytes: &t, count: 8))
        field(4, parameters)
        field(5, output)
        field(6, activityLog)
        return h.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// Call once, when the run has finished and its output and log are in place.
    public static func seal(_ run: Run) { run.sha256 = digest(run) }

    public static func check(_ run: Run) -> Status {
        guard let stored = run.sha256 else { return .unsealed }
        return stored == digest(run) ? .matches : .mismatch
    }
}
