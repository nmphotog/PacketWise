# PacketWise — Data Model V1 and Core Engine

Status: **All five decisions confirmed** (2026-12-14). Nothing here is built yet.
Lessons applied from the TerraGlyph retrospective: decide the model before features,
one engine for every screen, export contract and golden tests first, decide "data or display aid" per field.

---

## 1. Code layout: one engine, many screens

Three layers, two of them as a local Swift package so a future Mac app reuses them as-is:

| Layer | Contents | Depends on | Tested on |
|---|---|---|---|
| **PacketCore** (package) | IPv4/IPv6 types, subnet/summarization/VLSM math, DNS message codec, EUI-64, result types | nothing | macOS, fast unit tests + golden files |
| **PacketNet** (package) | probes (TCP, ICMP, UDP, DNS, TLS), the **Courier**, interface info | PacketCore, Network, Darwin | simulator + device |
| **App** | SwiftUI screens, SwiftData store, exports | both | simulator + device |

Rule: no SwiftUI in the package. SwiftData lives only in **PacketStore** (a third package module, 2026-12-14), so the schema, store loader and migration tests are shared with a future Mac app and run on macOS in seconds. No socket code in the app target.

## 2. The Courier: every packet goes through one door

Every probe asks the Courier for permission before it sends anything. The Courier:

1. **Enforces politeness:** a global limit on concurrent connections and packets per second, shared by all tools at once.
2. **Writes the activity log:** one entry per thing sent (time, protocol, destination, port, bytes). Because it's the only door, the log is complete by construction.
3. **Starts the clock:** a probe's timer starts when the Courier releases it, not when it was queued. That fixes today's 170–300 ms LAN latency bug at the root.
4. **Cancels cleanly:** Stop cancels the task tree; nothing queued gets sent after Stop.

Defaults (confirmed 2026-12-14): 32 concurrent connections, 100 packets/s, port checks one host at a time.
A "Lab mode" switch can raise the limits, off by default and visibly marked when on.

## 2a. One probe spec for every tool

Ping, trace, port check and Identify all describe a packet the same way; each tool only presets fields:
`protocol (ICMP / UDP / TCP), dstPort, srcPort?, ttl?, payloadSize, dontFragment, dscp?, timeout, count, interval`.
TCP means a full `connect()` (no raw sockets on iOS): open = SYN-ACK, closed = RST, filtered = timeout; the
connection closes right after the handshake. Fields the feasibility spike can't confirm are greyed out in
the UI with a one-line reason. Fingerprinting follows the brief's "targeted, not sweeping" rule.

## 3. Tools share one shape

```swift
protocol NetTool {
    associatedtype Parameters: Codable & Sendable
    associatedtype Output: Codable & Sendable
    static var kind: ToolKind { get }
    func run(_ p: Parameters, courier: Courier) -> AsyncThrowingStream<ToolEvent<Output>, Error>
}
enum ToolEvent<Output> { case progress(Double), partial(Output), finished(Output) }
```

Every tool streams results as they arrive, can be cancelled, and produces a Codable output
that the store saves and the exporter writes. Screens render ToolEvents; they never touch sockets.

## 4. Data model V1 (SwiftData, versioned from day one)

`VersionedSchema` V1 with an upgrade test from the first release. The store is **never deleted**
when it fails to open; it's moved aside and the user is told.

### Site *(optional, workflow users only)*
`id, name, notes, createdAt`. Runs without a site are "Unfiled". Nothing requires a site.

### Run: one execution of one tool
| Field | Why it's in V1 |
|---|---|
| `id, tool (ToolKind), target, startedAt, endedAt` | basics |
| `status` (completed / cancelled / failed) + `errorText` | stopped scans are still records |
| `parametersJSON, outputJSON, payloadVersion` | typed Codable payloads; version lets old runs decode forever |
| `context` (NetworkContext, embedded) | interface, IPv4/mask, IPv6 addresses, gateway, DNS servers, public IP/ASN *at that moment* |
| `site?` | workflow |
| `runbookRunID?` | reserved now so Phase 2 runbooks need no migration |
| `deviceName, appVersion` | provenance in handoff reports |
| `activityLog` (compressed blob) + `packetsSent`, `bytesSent` | change-control record (see §5) |

### HostObservation: only for discovery runs
`run, ip (v4 or v6), names [source: bonjour/netbios/dns/eui64], services, latencyMs, firstSeenInRun`

Why an entity and not a blob: we **query and diff** hosts across runs ("new since last scan").

**Rule for every future field:** an entity if we query or diff it across runs; a Codable blob if
we only ever show or export it; UserDefaults if it's a display preference (not data at all).

### ExportRecord
`id, createdAt, format, runIDs, files [name, sha256, bytes]`. Every export writes a manifest;
re-checking a file against its manifest is one tap.

### Not in the database (display preferences → UserDefaults)
Appearance (light/dark/system), text size, list sort order, last-used tool parameters.

## 5. Activity log storage

Per-run compressed newline-delimited JSON blob, plus counters on the Run.
A /24 discovery is ~2,500 entries; as database rows that's a lot of churn for data we only
ever read whole (show or export). As a blob it's one write, and still exact.

## 6. Exports (contract before code)

- Formats: JSON (complete, machine-readable), CSV per tool, PDF handoff report.
- Column lists defined once per tool in PacketCore, with golden-file tests, before the first export ships.
- Every export folder gets `MANIFEST.sha256` in `sha256sum` format, so `sha256sum -c` verifies it on any Linux box.

## 7. Tests from the start

- PacketCore: unit tests + golden files for calculators, summarization, DNS codec, CSV columns.
- Courier: politeness limits and log completeness, with a fake transport.
- Store: V1 fixture database kept in the repo for every future migration test.

## Decisions (owner, 2026-12-14)

1. **SwiftData.** ✅
2. **Local-only in V1.** Profiled network data is sensitive; any sync (iCloud or otherwise) is strictly opt-in, never a default. ✅
3. **Politeness:** 32 connections / 100 pps / ports one host at a time; opt-in, clearly marked Lab mode raises the limits. ✅
4. **Activity log:** one compressed log per run. ✅
5. **Visit records:** Site + run times; no Visit record in V1. A "visit" is shown by grouping a site's runs by time, computed on screen, not stored. If a real Visit record is ever needed, it's a new entity plus one optional link: a lightweight migration. `runbookRunID` stays reserved. ✅
