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

## Roadmap (subject to change per feature)

### Phase 0 — Foundation
- [x] Rename to PacketWise; bundle ID `com.epiglyph.PacketWise` (2026-12-14)
- [x] Minimum iOS 26 (2026-12-14): same devices as iOS 27 (iPhone 11 / SE 2nd gen and newer); one Liquid Glass design, no version branches
- [x] Swift 6 language mode, strict concurrency (2026-12-14); builds with zero warnings
- [ ] Tools-based app structure. **Home screen = direction A, "Toolbox"** (2026-12-14): current-network card on top, tool grid below, tabs Tools / Sites / History / Calcs. Mirrors TerraGlyph's dashboard. Direction B (network health) becomes the network card's detail view; direction C (job runbook) lives under Sites. Mockups: claude.ai design canvas "PacketWise UI directions".
- [ ] Appearance (light/dark/system) and text-size settings
- [x] Courier: app-wide politeness, per-run activity log, queue time excluded from latency (2026-12-14)
- [ ] Apply for Apple's multicast networking entitlement (long lead time)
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
- **WHOIS and RDAP**
- **Identify:** reply TTL → hop count and likely OS family (64 / 128 / 255 initial TTL), plus banners and TLS certificate on ports the user picks, plus the **IP ID pattern** (always 0, constant, +1 each, rising shared counter, random): an OS hint, a sign of several machines behind one address (interleaved counters), and with a shared counter, how busy the host is. Groundwork done 2026-12-14: Ping records each reply's IP ID and shows the pattern. To verify on device: byte order against tcpdump on the Mac. Every result shows how it was inferred and how confident it is. *Evaluate when we get there.*
- **SSH details (no terminal):** read the server's version line (e.g. `SSH-2.0-OpenSSH_9.6`) and host key fingerprint without logging in, under Identify, to confirm a device's identity or spot a changed host key. Plus an "Open in SSH app" action on host rows (`ssh://` link to whatever SSH app the user has). A full terminal stays out of PacketWise: it's its own product, the field is crowded (Prompt, Termius, Blink), and PacketWise holds no credentials (owner, 2026-12-14).
- **TLS/HTTP inspector:** chain, expiry, headers; optional client-certificate (mTLS) mode
- **Sites:** scans and tests filed per site, before/after diffs
- **Activity log:** every packet the app sent, for change control
- **Handoff report:** PDF/JSON with SHA-256 manifest
- **Commissioning runbooks:** ordered pass/fail checks (link, DHCP, gateway, DNS, internet, required ports)

### Phase 3 — Entitlement or setup dependent
- SSDP/UPnP discovery and Wake-on-LAN (multicast entitlement)
- SNMP sysName/sysDescr
- iperf3 client

- **SSO trace (SAML and OIDC)** in an in-app browser: decode redirect and POST bindings (POST via an injected script that reads the auto-submitted form; spike first), show issuer, destination, audience, InResponseTo, NotBefore/NotOnOrAfter vs device clock, which parts are signed, signing certificate (shared with the TLS inspector), encrypted-assertion presence; OIDC `id_token` claims. Signature verification later. Limits: only flows run in our browser. Assertions are bearer credentials full of personal data: never stored or exported by default, redacted on screen until revealed, saving is opt-in.

### IPv6 (woven through every phase)
- Link-local, global and temporary addresses with prefixes
- Ping, trace and ports over v6; AAAA and `ip6.arpa` PTR lookups
- Compress/expand notation, prefix delegation planning (/48 → /56 → /64), EUI-64 decode
- Readiness check: v6 connectivity, DNS over v6, NAT64/DNS64 detection (`ipv4only.arpa`, RFC 7050)
- Discovery: Bonjour v6 addresses; `ff02::1` all-nodes ping to be verified against the multicast entitlement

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

## Open items
- Review the TerraGlyph retrospective for lessons before Phase 0 code.
- Set up a build watcher for this repo.
