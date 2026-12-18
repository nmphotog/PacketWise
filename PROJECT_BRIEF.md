# PacketWise — Project Brief

Living document. Decisions are recorded with dates; anything marked **Proposed** is not yet confirmed.

## What it is
An iPhone/iPad network troubleshooting and deployment tool for field techs and site admins.
Formerly NetMapper Air (renamed 2026-12-14 to avoid confusion with Nmap, "the Network Mapper").

- Publisher: EpiGlyph LLC · Bundle ID: `com.epiglyph.PacketWise`
- Repo: `nmphotog/PacketWise`
- Owner is the target customer: a working CCNA who has done this job without good mobile tools.

## Positioning
- The segment is crowded with buy-once toolboxes at $1–$7 (Network Analyzer Pro, iNetTools Pro, NetTools Pro, IT Tools, NetMonitor) and Fing on subscription.
- **UX is the decider.** We win on design, reliability and field workflow, not on the tool list alone.
- **Buy-once pricing, under $10.** Exact price TBD. No subscription, no ads, no data hostage.

## Principles
1. **Polite by default.** Safe for production networks: rate-limited, single-host by default, no nmap-style sweeps of ports.
2. **Honest about iOS.** Never imply a capability the platform doesn't allow.
3. **Field-ready UI.** Large text option, big tap targets, in-app light/dark choice independent of the system.
4. **Integrity.** Exports carry an unobtrusive SHA-256 manifest.
5. **Workflow is optional.** Sites, runbooks and reports are there for those who want them; a quick ping never requires them.
6. **Targeted, not sweeping.** Fingerprinting uses normal client behavior (one expected connection to a host and port the user picks), never a brute sweep of a network the user doesn't own or manage.

## Path to release (owner, 2026-12-15)
The order from here. Each phase finishes before the next starts.
1. **Core solid.** Every tool works every time. A reliability audit, tool by tool: the network changing mid-run (Wi-Fi to cellular, VPN, captive portal); IPv6-only, cellular-only and no-gateway networks; lock, background and Stop at every stage; timeouts and hostile replies, with every parser fuzzed; Release builds on the device as the real test; the task-group working rule checked everywhere. Findings ranked by severity, fixed and committed one at a time, plus a device test checklist for the owner.
2. **Product lock and security review.** Back to our own standards before anything else ships: (a) does every tool still pass the checklist below, so it exists for good-faith network engineering and not for misuse; (b) a fresh look at PacketWise's own attack surface: anything a hostile network, server, certificate or file could use against the phone it runs on.
3. **Finishing pass.** Up to Apple's standards: Human Interface Guidelines, accessibility, App Review guidelines, privacy manifest, iPad layout.
4. **Assess an Android port.** A good first Android project: the protocols are standard; only the platform APIs differ.
5. **Diagrams** (`.vsdx` that works in Visio, spike first), after the above.

## Roadmap (subject to change per feature)

### Phase 0 — Foundation
- [x] Rename to PacketWise; bundle ID `com.epiglyph.PacketWise` (2026-12-14)
- [x] Minimum iOS 26 (2026-12-14): same devices as iOS 27 (iPhone 11 / SE 2nd gen and newer); one Liquid Glass design, no version branches
- [x] Swift 6 language mode, strict concurrency (2026-12-14); builds with zero warnings
- [ ] Tools-based app structure. **Home screen = direction A, "Toolbox"** (2026-12-14): current-network card on top, tool grid below, tabs Tools / Sites / History / Calcs. Mirrors TerraGlyph's dashboard. Direction B (network health) becomes the network card's detail view; direction C (job runbook) lives under Sites. Mockups: claude.ai design canvas "PacketWise UI directions".
- [ ] Appearance (light/dark/system) and text-size settings
- [x] Courier: app-wide politeness, per-run activity log, queue time excluded from latency (2026-12-14)
- [x] Apply for Apple's multicast networking entitlement (long lead time): **requested 2026-12-15** for SSDP/UPnP discovery, Wake-on-LAN and ff02::1 all-nodes discovery, all user-initiated, link-local and rate-limited. **Granted 2026-12-18** (team level); enabled on the App ID and in `PacketWise.entitlements` (`com.apple.developer.networking.multicast`).
- [x] **Feasibility spike** on a real iPhone (iOS 27, Wi-Fi), 2026-12-14. All in user space, no raw sockets:

  | Capability | Result |
  |---|---|
  | ICMP echo (datagram ICMP socket) | ✅ 3.7 ms to gateway |
  | Reply TTL (for Identify) | ✅ both ways: IPv4 header is included in the payload, and `IP_RECVTTL` cmsg works |
  | ICMP traceroute (TTL on ICMP socket) | ✅ Time Exceeded received |
  | UDP traceroute (TTL on UDP socket) | ✅ UDP socket errors `EHOSTUNREACH`; Time Exceeded also visible on an ICMP socket |
  | TCP traceroute (TTL on a connecting TCP socket) | ✅ connect fails `EHOSTUNREACH`; Time Exceeded also visible on an ICMP socket |
  | UDP port unreachable | ✅ connected UDP socket reports `ECONNREFUSED` |
  | DF bit (`IP_DONTFRAG`) | ✅ 1472-byte payload sent; 2000-byte refused with `EMSGSIZE` |
  | DSCP (`IP_TOS`) | ⚠️ kernel accepts and reads back 0xB8; on-wire marking not yet verified with tcpdump |

  Caveats: hop 1 only; multi-hop traces and matching ICMP errors to probes (embedded headers) get proven when traceroute is built. The ICMP socket sees Time Exceeded caused by UDP and TCP probes, so all three traceroute modes are possible.

### Phase 1 — Daily drivers
- **Discovery 2.0:** ICMP sweep ✅; follow-up TCP/UDP for silent addresses ✅; **Bonjour** ✅ (2026-12-14: browses 24 service types for 3 s, resolves each over a UDP "connection" so the service gets no packet, names and icons devices, can find devices that ignore ping; the list lives in `BonjourCatalog` and a test keeps Info.plist `NSBonjourServices` matching); **NetBIOS** ✅ (node status, unicast UDP 137: computer name, workgroup and, from Windows, MAC). Still to do: saved scans and the "new since last scan" diff
  - **First requirement (device test 2026-12-14):** a cold first scan must not miss hosts. Through the Courier on a real iPhone over Wi-Fi, the cold scan found 13/20 devices; an immediate warm rescan found 20/20 (Simulator on wired Mac: 20/20). Cause: first-contact delay (ARP + Wi-Fi radio) pushes some first replies past the 1 s timeout. Scan time 80–90 s at standard politeness (~2,400 probes), because silent addresses hold a permit for the full timeout.
  - Planned fix: a warm-up pass (one cheap packet per address, e.g. the ICMP sweep), then the real probes with short timeouts. Measure against the baseline above: 13/20 cold, 20/20 warm, 80–90 s.
  - [x] Warm-up pass built (2026-12-14): ICMP sweep (one echo per address, Courier-paced, one listener), then TCP probes only for silent addresses. The status line reports each pass's count and time. **Awaiting device measurement** before tuning TCP timeouts or ports.
- [x] **Ping** (2026-12-14): ICMP echo on a datagram ICMP socket through the Courier; continuous or 5/10/100, interval, payload, TTL, DF; live min/avg/max, loss, jitter (mean |Δ| of consecutive replies) and chart; TTL-exceeded and unreachable replies reported with their source. IPv4 only for now (IPv6 ping comes with the IPv6 work). Tests: codec, stats, loopback end to end
- [x] **Discover follow-up probes** (2026-12-14): list is ready after the ping pass; addresses that ignored ping get a background check (banner with progress and Stop). Advanced: TCP (10 ports, on by default) and/or UDP to 33434, traceroute style (off by default; ICMP port unreachable = host found). Hosts found this way are tagged "No ping · found by TCP/UDP". Needs closet testing: echo blocked, all ICMP muted, firewalld REJECT vs DROP. Known gap to confirm: firewalld REJECT (admin-prohibited) on TCP likely reads as filtered
- [x] **Ports** (2026-12-14): one host, TCP connect (open / closed / filtered, with RTT and service name). Presets (Web, Remote admin, Mail, File sharing, Network gear, Printers, Directory) or a custom list with ranges, capped at 256 ports per check; through the Courier, so standard politeness applies. Advanced: timeout, hide closed. Later: UDP checks where a reply proves something (DNS, NTP, SNMP), banner grab, save to a Site
- [x] **DNS** (2026-12-14): our own client, not the system resolver, so TTLs, flags (AA/RA), rcode and UDP/TCP are shown as sent. 10 record types (A, AAAA, CNAME, MX, TXT, NS, SOA, PTR, SRV, CAA); an IP typed as the name becomes a PTR lookup. Ask several resolvers at once (system, Cloudflare, Google, Quad9, or any IP) and compare side by side. UDP with EDNS0 (1232), TCP on truncation or forced; RD toggle. Codec is bounds-checked and pointer-loop-safe. Later: DoH/DoT, DNSSEC flags, ASN via Team Cymru
- [x] **Interface info** (2026-12-14): Wi-Fi vs wired and gateways from `NWPathMonitor`, DNS servers from libresolv (C shim), IPv6 addresses with scope from `getifaddrs`. **Public IP is tap-to-check only** (it contacts an outside service): Cloudflare `https://1.1.1.1/cdn-cgi/trace`, through the Courier so it's logged. ASN arrives with the DNS tool (Team Cymru DNS lookup). Device test pending: DNS servers via libresolv on iOS
- [x] **Calculators (offline)** (2026-12-14): one generic prefix engine for IPv4 (UInt32) and IPv6 (UInt128). Subnet details with binary view (network bits highlighted), RFC 3021 /31, dotted-mask input; IPv6 compressed/expanded (RFC 5952), size, /56 and /64 counts. Summarization: single covering prefix, exact aggregates, and the over-coverage warning, with common bits shown in binary. VLSM (IPv4): largest first, aligned, says which subnet doesn't fit. IPv6 prefix-delegation planning still to come.
- ~~Known bug: LAN latency reads 170–300 ms~~ Fixed 2026-12-14 by the Courier (timer starts after release): device and Simulator now read 1–14 ms on the LAN.

### Phase 2 — Deeper tools
- [x] **Route (traceroute)** (2026-12-14): ICMP, UDP (33434 up) or TCP to a chosen port, rising TTL, 3 probes per hop, through the Courier. One ICMP listener matches Time Exceeded and Unreachable to probes by the quoted header (echo sequence, UDP destination port, TCP source port); the probe's own socket reports SYN-ACK, RST or port unreachable from the target. Load-balanced hops show every address; unreachable codes shown (!N !H !X…); reverse-DNS names per hop. Verified on the Mac: all three modes to 1.1.1.1 match hop for hop; loopback tests for each mode. Device test pending. Later: IPv6, AS numbers per hop, MTU discovery with DF
- [x] **Whois (RDAP)** (2026-12-15): one field takes a domain, IPv4/IPv6 address or AS number and says which it is. RDAP via IANA's bootstrap files (HTTPS only, cached a week); a domain whose TLD has no RDAP falls back to classic WHOIS on port 43 (IANA names the server) and says so quietly in the source line (owner). Domains: registrar, dates with an expiry countdown (orange under 30 days, red expired), status, DNSSEC, name servers, contacts, "Redacted for privacy" shown honestly. Addresses: range, CIDR, organization, registry, plus origin AS and name from Team Cymru over DNS. AS numbers: holder, registry, dates. Raw reply viewable; saved to History. Security: queries go only to public registries, one lookup per tap, no bulk mode; the screen says lookups are sent to them; every string sanitized, lists capped, replies capped (2 MB RDAP, 64 KB WHOIS), parsers fuzzed. Sequential, no task group. Name stays "Whois" (owner). Next: **origin AS on Trace hops, opt-in** (each hop's address would go to Team Cymru) (owner, 2026-12-15)
- [x] **Identify** (2026-12-15): one host at a time. Six pings (reply TTL → hop count and OS family; IP ID pattern), banners on 13 standard ports (connect, read up to 1 KB for 2 s, hang up; never answer a prompt), one `HEAD /` with an honest User-Agent on 80, 8000 and 8080, reverse DNS and NetBIOS. Every sign is shown with its weight (strong, medium, weak) and what it means; the verdict says how many signs agree and disagree, and confidence is High only when a device names itself (a banner). No end-of-life or vulnerability hints (owner). Discover gives every host a free first guess from its ping TTL and opens Identify per host. SSH host-key fingerprint later, as its own module. Verified on device: a UniFi gateway (Debian, High) and a ThinkPad (Windows, Medium). A rising IP ID counts for Windows and network gear and no longer against Linux (owner, 2026-12-15).
- **SSH details (no terminal):** read the server's version line (e.g. `SSH-2.0-OpenSSH_9.6`) and host key fingerprint without logging in, under Identify, to confirm a device's identity or spot a changed host key. Plus an "Open in SSH app" action on host rows (`ssh://` link to whatever SSH app the user has). A full terminal stays out of PacketWise: it's its own product, the field is crowded (Prompt, Termius, Blink), and PacketWise holds no credentials (owner, 2026-12-14).
- [x] **HTTP (curl-style requests)** (2026-12-15): method, URL, optional headers and body, one request per tap; status, response headers, the redirect chain hop by hop (not followed unless asked, at most 10), body preview for text (2 MB read cap, 64 KB shown) with the body's SHA-256, timing waterfall (DNS, connect, TLS, waiting, download) from URLSession task metrics, TLS version, cipher, trust result and chain summary. Ephemeral session: no cookies, cache or saved credentials. Secret headers (Authorization, Cookie, Set-Cookie, anything with token, secret, password, session) are sent but saved to History only as "redacted, N characters"; the request body is saved only as its size; credentials in the URL are refused. ATS: `NSAllowsLocalNetworking` allows plain http to LAN addresses and .local names; plain http to internet names stays blocked (owner to decide on `NSAllowsArbitraryLoads`). Tile named **HTTP**, captioned "curl-style requests". Client certificate (mTLS) comes with the TLS tool.
- [x] **TLS inspector**, the `openssl s_client -showcerts host:port` view (2026-12-15): handshake only, nothing sent after it. The chain exactly as the server sent it (up to 10), each certificate as **PEM** (copy, share, or the whole chain like `-showcerts`) and **decoded** by PacketWise's own DER/X.509 reader (subject, issuer, validity with an expiry countdown, SANs, key type and size, signature algorithm, serial, SHA-256 and SHA-1 fingerprints, key usage and extended key usage, basic constraints, OCSP, CA Issuers, CRL, SCTs). Shown **even when it fails validation**; trust is its own line, checked for the host or the SNI given. Negotiated version (TLS 1.0 and 1.1 still inspected, flagged deprecated) and cipher; handshake time; whether iOS added certificates to finish the chain. Optional SNI override. **mTLS**: import a .p12 with its password; the identity is held **in memory only** until PacketWise quits (posture: no credentials stored), offered only if the server asks; the screen says when the server asked and which CAs it accepts. The DER reader is strict (DER only, bounded lengths, depth 32) and fuzzed with mutated and truncated certificates. Reached from the TLS tile, HTTP's "Inspect TLS ›" and Identify's ports 443 and 8443.
- **Sites:** scans and tests filed per site, before/after diffs
- [x] **Exports** (2026-12-15): from a run, a visit, a site, or History's current list. One zip: `runs/` (one JSON per run: parameters, results, the network at the time, the activity log, the run's SHA-256 and whether it still matches), `csv/` (one table per tool; columns fixed in PacketCore `ExportColumns` with golden tests; cells a spreadsheet would run as formulas are prefixed with an apostrophe), `README.txt` ("handle like credentials", how to verify) and `MANIFEST.sha256` in `sha256sum` format. The sheet shows the zip's own SHA-256. Each export is recorded (`ExportRecord`). Files are written with Complete protection to a temporary folder, one export at a time. PDF handoff report later.
- [x] **Working at a site** (2026-12-15): "Work here" on a site files every new run under it (a banner on Tools shows it, with End). It ends by itself 4 hours after the last run filed there, the same gap that starts a new visit, so a forgotten session never files the next job under the old site. Filing isn't covered by a run's SHA-256, so it never affects integrity.
- **Activity log:** every packet the app sent, for change control
- **Handoff report:** PDF/JSON with SHA-256 manifest
- **Commissioning runbooks:** ordered pass/fail checks (link, DHCP, gateway, DNS, internet, required ports)

- [x] **Small adds** (owner, 2026-12-16):
  - **Wake**: Wake-on-LAN magic packets (3 × 102 bytes, UDP 9 or 7) to the subnet broadcast, 255.255.255.255 or a host IP, bound to Wi-Fi/Ethernet. No SecureOn password: a password would be a secret, and secrets come in only as .p12. No reply exists, so the app says "sent", never "woke".
  - **Time**: plain NTP v4 (UDP 123), one query per chosen server (gateway, time.apple.com, pool.ntp.org, or typed). Reads clocks, never sets one. Reply must come from the server's address and port and echo our transmit timestamp. Kiss-o'-Death shown as a refusal.
  - **Path MTU** (in Ping): DF on, largest size first, then halving; two tries before a size counts as vanished. Too-big probes that vanish with no "fragmentation needed" are named a black hole (the owner's 900-byte site-to-site case).
  - **DNS TXT hint**: when a name's TXT answer is SPF alone, offers `_dmarc`, `_acme-challenge`, `default._domainkey` and `_github-pages-challenge-<owner>`.
  - Hosts for the Privacy page: Time contacts only the servers the user picks; time.apple.com and pool.ntp.org are offered as chips, never asked unless tapped.

### Phase 3 — Entitlement or setup dependent
- SSDP/UPnP discovery (multicast entitlement). Wake-on-LAN shipped 2026-12-16: unicast and, since the entitlement (2026-12-18), subnet and all-ones broadcast
- SNMP sysName/sysDescr
- iperf3 client

- **SSO trace (SAML and OIDC)** in an in-app browser: decode redirect and POST bindings (POST via an injected script that reads the auto-submitted form; spike first), show issuer, destination, audience, InResponseTo, NotBefore/NotOnOrAfter vs device clock, which parts are signed, signing certificate (shared with the TLS inspector), encrypted-assertion presence; OIDC `id_token` claims. Signature verification later. Limits: only flows run in our browser. Assertions are bearer credentials full of personal data: never stored or exported by default, redacted on screen until revealed, saving is opt-in.

### Accessibility Nutrition Labels (owner, 2026-12-16)
- 1.0 claims only what has been checked: Dark Interface and Differentiate Without Color Alone; Larger Text and Sufficient Contrast once the release test passes at the largest size and contrast is checked.
- **1.1, maybe:** VoiceOver (and Voice Control) on the label, after a full VoiceOver pass of the common tasks. The groundwork is in (rows read as one item, 44-point targets, labelled icon buttons).

### History: delete what's shown (owner, 2026-12-17: parked for 1.1)
A ••• menu beside Export: Select, "Export N runs shown…", and "Delete N unfiled runs shown…", which follow the filter and search. One confirmation spells out the counts; runs filed under a site are kept unless "Also delete the N filed runs" is pressed. The full wipe stays in Settings › Data & privacy. Mockup on the canvas (HistoryClearMenu, HistoryClearConfirm).

### IPv6 (owner, 2026-12-17: tiers 0 and 1 ship in 1.0)
1.0 reaches IPv6 targets: **Ping** (ICMPv6 echo), **Ports** (TCP connect), **DNS** (IPv6 resolvers), **Time** (NTP), **HTTP** and **TLS**. A name with an IPv4 address uses IPv4 (prefer IPv4, like most tools); an IPv6-only name or a typed IPv6 address (brackets and `%zone` allowed) goes over IPv6. Trace, Identify, path MTU and Discover stay IPv4 and say so.
- Tier 2, next: Trace over IPv6 after a device spike confirms iOS delivers ICMPv6 Time Exceeded to a datagram socket; path MTU over IPv6 (Packet Too Big carries the MTU); origin AS for IPv6 hops; Ports reject spotting over ICMPv6.
- Tier 3: Discover IPv6 neighbors (Bonjour now; `ff02::1` and Wake to `ff02::1` are unblocked: entitlement granted 2026-12-18). Unicast Wake over IPv6 needs NDP, as hit-or-miss as IPv4 unicast.
- Tier 4: address types on Home (global, temporary, ULA, link-local), readiness check (NAT64/DNS64 via `ipv4only.arpa`), Identify over IPv6 (no IP ID), prefix-delegation planner and EUI-64 in Calcs.

## Security and abuse posture (owner, 2026-12-14)
PacketWise is a tool of goodwill and knowledge. Network engineering is hard, and the tool has to be genuinely useful to the people doing it, but it should not make misuse easy. Every new tool, and every change to an existing one, is checked against the rules below before it ships.

The rules are a default, not a wall. Where a real need runs against one, the rule can be met with **qualifications** instead of being dropped: a tighter limit, an explicit acknowledgment, local-subnet only, an activity-log entry, a clear note in the UI. The qualification is written here next to the rule, with the reason.

**Already true by design**
- Every packet goes through the Courier: 32 at once, 100 per second by default; Lab mode is opt-in.
- Ports: one host per check, at most 256 ports, full TCP connects only (the target sees and logs them; iOS has no half-open scans).
- Discover: the attached subnet only, up to a /22 (1,022 hosts, about 10 s of ping sweep at the default pace). On anything larger, only the device's own /24. Campus subnets are often /22 or /23, so a hard /24 cap would hide part of the network being worked on (owner, 2026-12-15).
- No raw sockets: no spoofed or hand-built packets, no packet capture.
- No credentials stored; no login, brute-force or exploit tools.
- Activity log: a record of everything the app sent.

**Checklist for each tool**
- [ ] **No evasion.** No decoys, spoofed sources, fragmentation tricks or timing games meant to slip past logging or IDS. Being visible to the target is a feature.
- [ ] **Targeted, not sweeping.** Multi-host operations stay on the local subnet; anything beyond it takes one target at a time.
- [ ] **No automation hooks for scanning.** No Shortcuts/App Intents that make mass scanning scriptable, or only with hard caps.
- [ ] **Facts, not attacks.** Identify shows versions, banners and certificates; no vulnerability matching or exploit guidance.
- [ ] **Lab mode is deliberate.** Explicit acknowledgment, still local-subnet only, turns itself off.
- [ ] **Exports are sensitive.** Diagrams, reports and logs are a map of a network: local unless the user shares them, with a short "handle like credentials" note; SSO assertions never stored by default.
- [ ] **Logged.** The tool's traffic appears in the activity log.

- [ ] **Secrets come in one narrow way.** Client identities (mTLS) are accepted only as password-protected `.p12` files, held in memory until PacketWise quits, never written to disk or the keychain. No PEM in any form: no bare or encrypted key files, no PEM certificates. Fewer ways in means fewer ways for key material to leak into a query, a log or an export (owner, 2026-12-15).

**Qualifications granted so far**
- **HTTP "Ignore certificate errors"** (curl's `-k`; owner, 2026-12-15). Needed for field gear with self-signed certificates. Qualified: off by default, applies to that one request only, the result is marked in orange, and the request is logged as insecure.

**Tools checked against the list**
- **Identify** (2026-12-15): one target per run; reads banners and never answers them (no logins, no credential tries); one `HEAD /` per web port with User-Agent `PacketWise/1.0 (Identify)`; six pings at 250 ms, not a flood; facts with their evidence, no vulnerability or end-of-life matching; every packet through the Courier and in the activity log; no App Intents.
- **TLS** (2026-12-15): one server per tap; the handshake is the whole exchange (no application data); certificates are facts with no vulnerability matching; a client certificate is never stored; logged in the activity log with the SNI and whether a client certificate was offered.
- **HTTP** (2026-12-15): one request per tap, one target; User-Agent `PacketWise/1.0 (HTTP)`; redirects off by default and capped at 10, each followed hop logged; "Ignore certificate errors" qualified as above; secrets sent but never stored; no App Intents.

### The device side: PacketWise's own attack surface (owner, 2026-12-14)
The other half of the posture: a hostile network must not be able to use PacketWise against the phone it runs on.

**Inventory (2026-12-14)**
- **Inbound services: none.** PacketWise never listens; it only reads replies to what it sent, and only while a tool runs.
- **Untrusted input the app parses:** DNS answers (any resolver, incl. hostile), ICMP replies and errors (anyone can send ICMP), NetBIOS replies, Bonjour names and types, reverse-DNS names, the Cloudflare trace (HTTPS, certificate-checked). Service banners and HTTP replies (headers, bodies) are sanitized before display. TLS certificates are decoded by a strict, fuzzed DER reader and every string sanitized. Coming later: SSDP XML, SSO assertions.
- **Memory safety:** parsers are Swift with bounds checks; raw-pointer code is limited to socket calls, getnameinfo and the libresolv shim.
- **Data at rest:** SwiftData store and activity logs in Application Support; display settings in UserDefaults.
- **Supply chain:** no third-party dependencies.
- **Entitlements:** multicast networking (granted 2026-12-18), nothing else.

**Mitigations in place**
- Every network parser is bounds-checked, pointer-loop-safe (DNS) and **fuzzed**: 20,000 hostile or mutated packets per test run across the DNS, NetBIOS and ICMP parsers, plus 5,000 hostile strings across the address, prefix and port-list parsers (`UntrustedInputTests`).
- **Display sanitizing:** every name that comes off the network (DNS, NetBIOS, Bonjour, reverse DNS) passes through `UntrustedText.display`. That strips control characters, bidi overrides (the "gpj.exe" trick), zero-width characters, and caps the length at 255.
- Replies are matched to what we sent (DNS ID, ICMP sequence and quoted headers, NetBIOS transaction ID) before they're believed.
- Fixed-size receive buffers and timeouts on every socket, so a flood can't grow memory or hang a tool.

**Per-tool checklist addition**
- [ ] **Untrusted input:** every new parser is bounds-checked, added to the fuzz test, and its strings go through `UntrustedText.display`. XML parsing (SSDP) uses no external entities or DTDs.

**Data-at-rest policy (decided 2026-12-14, guiding policy)**
- **File protection:** the store, activity logs and exports use Complete protection (`NSFileProtectionComplete`): unreadable whenever the phone is locked.
- **No extra app-level encryption** on top of iOS's. Revisit only if a customer requires it.
- **Wipe:** users can wipe scan history. "Wipe all history" deletes the store file (and any "Unreadable" copies the loader set aside) and starts a fresh one; deleting the file destroys its per-file key, so this is a cryptographic erase. Other deletions (a site, a run) are erased the same way: the data being kept is written into a brand-new file (`VACUUM INTO`), the old file is deleted, and its key goes with it (`StoreMaintenance.rebuild`; replaced the earlier secure-delete plan, which would have left deleted rows in a file whose key still exists). No overwrite passes: flash wear levelling makes them meaningless.
- **Publish the method openly:** a plain "How PacketWise erases your data" page on the website and in Settings. It states the method and its limit: a wipe cannot reach a backup made before it. Every claim on that page must be true.
- **Integrity:** SHA-256 for each saved run and in every export manifest. Signing handoff reports with a user certificate is a later option.

- **Backups:** off by default. The store's folder is excluded from iCloud and computer backups until the user turns on "Include in backups" (decided 2026-12-14). No iCloud capability needed; app-managed backup copies are not planned.
- **History and Sites** (decided 2026-12-14): runs are kept 90 days or 500 runs, whichever is larger; runs more than 4 hours apart start a new visit; deleting a site keeps its runs as Unfiled by default. Integrity: `Run.sha256` (schema V2), checked on open and export; a mismatch is shown, never repaired. Simulated size: about 12 KB per typical run, about 6 MB for 500.
- **Diagram** may become a separate one-time purchase (never a subscription); decide when it exists.

**To check before App Store submission:** Apple's current App Review guidance on network scanning and security tools (not yet researched).

## Not possible on iOS (say so in the app)
MAC addresses and vendor lookup (except via EUI-64), ARP/neighbor tables, LLDP/CDP, packet capture, Wi-Fi signal and channel surveys, VLAN tagging. SSID/BSSID needs location permission plus an entitlement.

## Name status
"PacketWise" is the working name. A prior PACKETWISE US mark (Packeteer, 2001) was cancelled in 2012. Before launch:
- [ ] USPTO search, Class 9 (note live PACKETWIZ mark, Class 42)
- [ ] Reserve the name in App Store Connect
- [ ] Domain

## Working rules
- Tool screens use `ActionButton` (centered capsule sized to its label; running a tool hides the keyboard) and `.keyboardDone()` (a hide-keyboard key above the keyboard) (owner, 2026-12-14).
- Return (Go) in a tool's target field runs the tool (owner, 2026-12-14).
- Every editable text field gets an ✕ clear button: `.clearButton($text)` for fields, `.clearButtonCorner($text)` for multi-line editors (owner, 2026-12-14).
- Push only on the owner's word. Local commits are fine before that.
- Commits use `nmphotog <30421818+nmphotog@users.noreply.github.com>`.
- Anything executable outside the Xcode project needs the owner's approval first.
- Build must be clean before any commit.
- **Test in Release before archiving:** one run from Xcode with the scheme's Run configuration set to Release, then back to Debug. Debug builds can hide memory bugs that the optimizer exposes (2026-12-14: DNS results lost and DNS All crashing in TestFlight build 60, clean in Debug).
- **Task groups return small values or one reference, never large structs.** Wrap a big result (a parsed response, an error existential) in a final class, as `DNSOutcome` does. Same 2026-12-14 bug: large values returned through a task group were lost or corrupted memory in the optimized build; Ports, returning a few bytes, was fine. Confirmed the same night: a Release build with only the tuple restored lost results again, and the debugger caught the fault live (`EXC_BAD_ACCESS` in `swift::AsyncTask::completeFuture`, jump to `0x900000000194bfeb`, the same address as the TestFlight crash). Likely a code-generation bug in the compiler or concurrency runtime, not yet proven; owner filing with Apple (standalone repro `TaskGroupLargeResultRepro.swift`).

## Open items
- Review the TerraGlyph retrospective for lessons before Phase 0 code.
- Set up a build watcher for this repo.
