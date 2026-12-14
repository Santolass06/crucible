# Home Network Audit — research and design

Status: M2.5 full implementation in `plan/sprint-06.md` (thin slice in
`plan/sprint-05.md`). Date: 2026-12-14. Examples are generic; no household,
host, MAC or SSID data.

Full M2.5 implementation notes: Safe and Intrusive levels; scope guard,
attestation and link-loss cancellation; Nmap + ARP + mDNS + SSDP discovery; HTTP,
TLS, RTSP, UPnP, ONVIF and SMB fingerprints; eight home entries (four cameras,
four routers) in a twelve-entry pack; one reviewed intrusive variant with
per-device opt-in; retest lineage and finding status; audit search indexing;
`jobs.audit_id`/`audit_stage`; redacted Markdown/JSON reports; Lean audit model
and differential test. Destructive content, default-credential attempts and the
full IEEE OUI database remain out of scope.

## Research read

Nmap NSE is precise and local but expert-only; `rtsp-url-brute` is brute/intrusive and `upnp-info` can follow a device-supplied location URL unless overridden [1]. Nuclei is broad and fast, but its community library is thousands of requests per target, has documented false positives, and excludes known DoS templates from the default run [2]. RouterSploit proves access but is effectively unmaintained (last GitHub release 2018) and has no patched controls [3]. OpenVAS/Greenbone and Nessus have the best evidence discipline — quality-of-detection, safe checks, unresponsive-host handling — but are heavy, noisy on IoT and server-shaped; Greenbone's community feed also excludes enterprise gear [4][5]. Fing identifies devices best but does not verify CVEs; Pi.Alert and Home Assistant's Nmap Tracker are presence monitors; ntfy is a notification transport, not a scanner [6][7][8]. Shodan/Censys are internet-wide, observational, and the opposite of a local audit [9].

Firmware matching (NVD/CPE data, cve-bin-tool, EMBA) is version/signature based: useful offline, backport-blind, and too heavy for an interactive audit [13][14]. Router EOL data is vendor-specific and inconsistent, so it belongs in curated content, not a scraper [15]. Default credentials remain the dominant IoT entry vector, but brute force is a lockout and legal hazard [16].

The gap is a local, curated, evidence-first audit a non-expert can finish and act on. Crucible should orchestrate its Nmap runner, job/search store, CVE pack and report pipeline, and add only the missing parts: scope guard, device identity, confidence and remediation.

## 1. Product definition and UX

**Home Network Audit** is a project-scoped preset. It creates one audit record, walks the user through five stages, and runs only allowlisted jobs from a fixed recipe. Reached from Projects → New → Home audit, and from the Local Network card in Toolbox. It is not a new scanner, not a fourth Safety Mode, and not an "attack-all" button.

Stages: **Scope** (private interface/subnet, detected gateway, ownership attestation, audit level) → **Discover** (bounded; counts, not a log) → **Review** (inventory; name unknowns, mark critical/spare, opt devices into intrusive checks) → **Findings** (by device; "what we saw / why it matters / what to do"; evidence and confidence on every row) → **Report** (summary, devices, findings, remediation, coverage and limits; Markdown/JSON; retest).

The audit level is a **recipe selector bounded by the global Safety Mode**, not a new gate:

| Level | Global mode | What runs | Default | Scope control |
|---|---|---|---|---|
| Safe | `safe` | passive/read-only probes, version/fingerprint, config hygiene | yes | whole audit |
| Intrusive | `intrusive`+ | Safe + selected intrusive variants; one documented default pair | no | per device |
| Destructive | `destructive` | Intrusive + reviewed availability proofs with a fixed benign action | no | per device marked spare; gateway excluded |

It can be lower than the global mode, never higher; raising it uses the existing Settings action. The single default-pair option in Intrusive is designed but not committed for M2.5; Q3 decides. The report records both levels at start and end. "Likely" is amber, never "vulnerable"; "Unknown" is grey; "No known issues" is followed by coverage and limits, not "secure"; one primary action per finding; no numerical risk score — show severity, confidence, exposure (LAN-only vs UPnP-exposed) and KEV, with inputs visible.

**Not in scope:** public IPs, CGNAT, ISP/neighbour subnets, guest networks the user does not administer, internet scanning, attack-all, autonomous propagation, credential brute force, config changes, shells, persistence, uploads.

## 2. Scope guard

One gateway function builds every audit target and argv; no audit job is built elsewhere. Deny by default.

| Rule | Behaviour |
|---|---|
| Interface | Up, carrier, IPv4 RFC1918 and the default route. Reject loopback, tunnels/VPN, public, CGNAT `100.64/10`, link-local `169.254/16`, multicast; IPv6 is post-MVP. |
| Subnet | On-link `/24` or smaller; refuse `/23`+ with "narrow the audit". No user-entered IP list or hostname. |
| Gateway | Default next hop must be inside the subnet; a tunnel or outside next hop aborts. |
| Targets | Network/broadcast excluded; the audit host is inventoried but not intrusively tested; gateway included and marked critical. |
| Redirects | HTTP, UPnP `LOCATION` and ONVIF `XAddrs` only in scope, max two hops; no public DNS. |
| Link loss | Netlink link/route change cancels jobs, marks `aborted_link_lost`, keeps partial evidence, never auto-resumes. |
| Unresponsive | Two consecutive timeouts, or a host that stops answering, end probing; mark unresponsive, continue, no retry storm. |
| Credentials | Safe: none. Intrusive: one documented default pair per selected device, one attempt, no dictionary, no retry. |
| Unknown device | Passive only until the user names it and marks it in scope. |
| Load | Safe: max 2 hosts in fingerprint/check, 1 stream/host, 20 pps/host, 100 pps discovery. Intrusive: 1 host, 1 check. Destructive: 1 device, 1 check, explicit start. No `-T4+` on fragile devices. |

The ownership attestation is one per audit, stored with timestamp and app version: "I own or administer this network and the devices I select." It is a scope declaration, not a per-action consent and not a legal opinion; it cannot unlock anything. Rate limits are token buckets and event waits, never sleeps. Safe ports are 80, 443, 554, 8000, 8080, 8443, 8554, 22, 23, 21, 445, 139 TCP plus 3702, 1900, 5353 UDP; no full `-p-`; Intrusive may add top 1,000 TCP. Every audit Nmap job carries `-n`; no external DNS.

## 3. Detection pipeline

Discovery uses the neighbour table, `nmap -sn -n` (ARP when `CAP_NET_RAW` is available), one mDNS PTR query with a 10 s listen and one SSDP M-SEARCH MX=2 with a 5 s listen; candidates are deduped by global MAC then IP. All windows are bounded and on-link.

Fingerprint uses OUI, mDNS/SSDP names, reverse PTR for on-link addresses, HTTP title/headers/TLS cert (`http-title`, `ssl-cert`), ONVIF WS-Discovery + one `GetDeviceInformation`, RTSP `OPTIONS`, UPnP description (`upnp-info`), optional SMB `smb-os-discovery`, and `-sV --version-light` banners. One application-layer request per protocol, no path brute force. OUI often names the radio/chip vendor, not the brand, and randomized MACs have none: it is one signal [13]. TLS subject/SAN is a strong router/NAS hint; a 401 from ONVIF is "present, auth required", not a failure; UPnP XML is untrusted (size cap, no external entities, in-scope URLs only); SMB is optional.

Matching precedence: exact model + firmware range + behaviour > model + range > vendor/product fingerprint > generic config. Two independent signals are required for `likely` without behaviour. If the pack notes vendor backports, version-only is `unknown`, not `likely`. NVD/KEV are pack metadata, never runtime calls [13].

Config checks: UPnP WAN enabled; Telnet open; plaintext HTTP admin; self-signed/default TLS; anonymous RTSP metadata; anonymous ONVIF info; SMBv1; EOL model; a port inconsistent with the class. These are hygiene findings, not CVE claims.

| Evidence | Max claim | Confidence | Control |
|---|---|---|---|
| Behaviour | Vulnerable | confirmed | patched fixture returns 401/fixed behaviour; one repeat |
| Version | Likely vulnerable | likely | vendor range, no backport note; else unknown |
| Fingerprint | Candidate | unknown/likely | second signal + pack mapping |
| Config | Hygiene finding | confirmed | direct observation, no exploit |
| Timeout/WAF/ambiguous | Unknown | unknown | never "safe" without negative evidence |

"Safe" requires negative evidence: the patched version and fixed behaviour are observed. A timeout, WAF, unsupported protocol or unknown build is `unknown`. Fragile classes (camera, printer, NAS, speaker, unknown) default to gentle mode: skip version detection and extra ports; destructive is excluded unless the device is marked spare.

## 4. CVE and content model

Extend the existing pack entry; no second format. Add `device_class`, `vendor`, `product`, `models`, `firmware` ranges, `fingerprint`, `evidence_kind`, `patched_control`, `remediation`, `eol`, `fragile`, `lockout_risk`, `exposure` and optional `default_pair` (intrusive). Existing `mode`, `variants`, `probe`, `false_positive`, `references` and `warning` stay authoritative.

Mapping: exact model + firmware + behaviour → confirmed; model + version range → likely unless a backport is common; vendor/product fingerprint without model → candidate, never a CVE claim; class + port/config → hygiene; unknown model → generic config only. Every entry has vulnerable, patched and ambiguous fixtures. The patched fixture must show negative evidence, not a different version string; the ambiguous fixture (catch-all, WAF, random banner) must yield unknown. False-positive evidence names baseline, patched control and ambiguous case.

Destructive variants follow the fixed-proof contract: one documented request, one captured response or timeout, no config writes, no credential changes, no shell, no persistence; device marked spare; warning states outage and recovery. Default credentials are not a dictionary: one vendor-documented pair, one attempt, Intrusive, per device, with a lockout warning; Safe shows an advisory without trying [16]. A rejected pair is not evidence of a strong password and is never reported as safe.

Content gates: 8–12 first-wave entries, each with a fixture and patched control; no speculative detectors. No auto-import of Nuclei templates. A pinned template may be an entry's engine only with a digest, reviewed matcher and patched fixture; the full library is not a home-audit feature.

## 5. Data model

Reuse the existing SQLite `projects`, `jobs`, `search_fts` and the planned reports table; the audit adds orchestration and device identity, not a second job store. `jobs` gains nullable `audit_id` and `audit_stage`.

| Table | Purpose | Key fields |
|---|---|---|
| `audits` | one run | project, interface, subnet, gateway, level, global mode at start/end, status, abort reason, attestation time, pack/app version |
| `audit_devices` | inventory | audit, primary IP, MAC (nullable), randomized flag, OUI, hostname, class, model, firmware, identity confidence, critical/spare/intrusive/fragile flags |
| `audit_observations` | evidence | device, protocol, field, value/redacted value, hash, observed_at, source |
| `audit_checks` | one entry/variant attempt | audit, device, entry, variant, mode, result, confidence, job, observation, timings |
| `audit_findings` | user-facing | audit, device, CVE (nullable), category, severity, confidence, status, remediation, first/last seen, retest_of |
| `audit_events` | state/scope changes | audit, kind, payload without secrets, at |

Dedupe by global MAC, else IP + hostname; a randomized MAC is never identity. Findings are unique per audit/device/entry/evidence kind; retest updates status and keeps history. Deleting an audit cascades its rows; project jobs/logs stay for the project audit trail.

Search adds `audit`, `device`, `finding` kinds; index display name, vendor, model, class, CVE, title, remediation; never MAC or serial by default. Snippets respect redaction. Evidence levels reuse minimal/standard/full/custom; full is local 0600 and excluded from share exports. Audit data lives with the project until deleted; raw observations may have a TTL; reports are immutable; findings are never auto-deleted.

## 6. Safety, privacy and legal

- **Authorization is per device, not per network.** A home LAN can contain a roommate's laptop, a landlord's router or an ISP gateway. The attestation covers "the network and the devices I select"; unknowns stay passive; ISP equipment is Safe-only unless the user confirms administration; guest devices are discovery-only.
- **No internet, CGNAT or neighbours.** Packets go only to on-link RFC1918 addresses; no public IP, public DNS, Shodan/Censys lookup or upload; an off-link UPnP/ONVIF URL is rejected.
- **No credential exfiltration or persistence.** A login bypass is evidence only; the session is discarded; no credential/token storage, config dump, user list, stream, write, reboot, factory reset, shell or file. One default pair, one attempt, only Intrusive, only on a selected device. Destructive is one fixed request with a documented temporary effect and a recovery note.
- **Data minimisation.** MAC, hostname, serial and model can identify a household. Store locally 0600, redact share exports by default, keep serials out of search, offer delete; no SSID in the MVP. Retention is explicit: project-scoped until delete; raw observations may have a TTL; findings are never auto-deleted.
- **Law.** Unauthorised access and impairment are criminal in many jurisdictions: Portugal Lei 109/2009 arts. 5–7 [10], UK Computer Misuse Act 1990 ss. 1 and 3 [11], US CFAA 18 U.S.C. § 1030 [12]. Authorization is factual and jurisdictional; this attestation is not legal advice. When in doubt, stop at discovery.
- **Safety Mode remains the only boundary.** The audit level cannot unlock anything; TERMS and the global mode still gate variants. No fourth mode, no per-action modal.

## 7. Test and fixture plan

All fixtures are local, synthetic and disposable; no real device data. Run the containerized fixtures rootless in a private `/24` in a network namespace with no default route.

| Fixture | Services | Proves |
|---|---|---|
| Router | HTTP admin with version + self-signed TLS, UPnP IGD, SSDP, Telnet | ID, UPnP/TLS/Telnet findings, CVE match, patched control |
| Camera | RTSP `OPTIONS`/`DESCRIBE`, ONVIF WS-Discovery + `GetDeviceInformation`, HTTP title | anonymous RTSP/ONVIF, model/firmware ID, fragile stop |
| NAS | SMBv1 on/off, HTTP admin | SMBv1, `smb-os-discovery`, patched control |
| Printer | IPP/HTTP only; unresponsive after N probes | stop-on-unresponsive, partial report |
| Speaker | mDNS/SSDP only, no ports | passive ID, unknown class |
| Ambiguous + silent | catch-all 200 / ARP only | unknown, not vulnerable; inventory only |

Integration tests run real Nmap and the audit engine in the namespace; parser/cancel tests use fake binaries; UI uses mocked IPC plus one real screenshot. Scope tests (public, CGNAT, link-local, multicast, `/23`, VPN, public hostname, off-link `LOCATION`, public redirect, gateway outside subnet, user IP list) must reject before a job exists. Rate/concurrency uses a timestamped fake tool (2/1/1 hosts). Link loss removes the route mid-scan and asserts cancel, abort and partial evidence. Evidence tests assert vulnerable/patched/ambiguous → confirmed/safe-or-unknown/unknown. Redaction tests assert MAC, serial, hostname and notes are absent from share export and present locally. Safety gating asserts audit level ≤ global mode, destructive needs mode + spare + selection, and lowering the mode cancels jobs.

CI has no external route and no live external scan; a guard rejects any test target outside loopback/test scope. The state machine and scope guard get a Lean model with a differential test; the diff gets mutation testing. A missing Podman records a skip, never a pass.

## 8. Roadmap, effort and risks

**M2.5, after M2 and before M3.** Depends on M1 Nmap/runner/jobs, M2 discovery/search/CVE loader, and the evidence/redaction primitives. M2.5 ships a thin Markdown/JSON audit report; M4's builder absorbs it without schema change. Do not block the audit on M4.

| Work | Days |
|---|---:|
| Scope guard, state machine, migrations | 3 |
| Discovery, dedupe, inventory UI | 3 |
| Fingerprint pipeline and parsers | 4 |
| Content fields, 8–12 entries, fixtures | 4 |
| Findings, remediation, report, retest | 3 |
| Tests, CI namespace, Lean, proof | 3 |
| **Total** | **18–22** |

A thin slice (Safe only, 3 fingerprint families, 4 entries) is 8–10 days. The full M2.5 is 3–4 focused weeks — the largest addition between M2 and M3, not "M2 polish".

Risks: false positives (curated entries, patched controls, confidence); device crash (gentle defaults, fragile class, stop-on-unresponsive, destructive only on spares); scope bypass (one scoped client, redirect tests); OUI mis-ID (multi-signal, never OUI-only for a CVE); content decay (quarterly review, pinned pack, EOL fields); over-trust (coverage/limits, unknown states); legal overreach (attestation, unknown passive, ISP warning); report leaks (redaction tests, share default, no serial in search).

**Post-1.0:** continuous monitoring/new-device alerts, router/DHCP imports, IPv6 ULA and multiple VLANs, internet-exposure lookup via Shodan/Censys (public data, no scanning), user-supplied firmware analysis with EMBA/cve-bin-tool, live NVD/KEV/EPSS sync, topology, WiFi survey, mobile/cloud. **Never:** attack-all, credential dictionaries, auto-exploitation, config changes, default uploads.

## 9. Comparable tools

| Tool | Discovery | Device ID | Vuln checks | Evidence / FP | Fragility | Local | Non-expert |
|---|---|---|---|---|---|---|---|
| Nmap + NSE [1] | strong | OUI/manual | NSE scripts; `rtsp-url-brute` is brute/intrusive | raw; no patched controls | timing/port choice | yes | expert-only |
| Nuclei [2] | target list | weak | huge library | community matchers, documented FPs | rate/concurrency; DoS excluded by default | yes | expert-only, noisy |
| RouterSploit [3] | target list | vendor scanners | exploit/default-cred modules | exploit success; no patched controls | limited | yes | expert-only, unmaintained |
| OpenVAS/Greenbone [4] | strong | CPE/product | VT feed, QoD, safe checks | QoD, overrides | safe checks, concurrency, fragile warnings | yes | heavy |
| Nessus Home/Essentials [5] | strong | plugin/product | plugin feed | safe checks are banner-based | safe + stop unresponsive | yes | current 5 IPs/30 days, non-commercial |
| Fing [6] | strong | best-in-class, cloud-assisted | no CVE verification | model guesses can be wrong | scan limits | local scan, cloud ID | best consumer UX |
| Pi.Alert [7] | ARP/DHCP/DNS | OUI/hostname | none | presence only | cron ~5 min | yes | inventory/alerting |
| HA Nmap Tracker [8] | local polling | MAC/hostname | none | presence only | Nmap options | yes | presence, not audit |
| Shodan/Censys [9] | internet-wide | external banners | external exposure | observational, external snapshot | n/a | no | contrast, privacy risk |
| **Crucible Home Audit** | strong (local) | OUI + mDNS/SSDP/HTTP/TLS/ONVIF/RTSP/UPnP | curated CVE pack + config checks | confirmed/likely/unknown; patched/ambiguous fixtures | gentle mode, stop-on-unresponsive, spare-only destructive | yes | guided, plain language |

Nmap/Nuclei give coverage without a home-user evidence model; OpenVAS/Nessus give evidence discipline without IoT identity or consumer UX; Fing/Pi.Alert give identity/presence without verification. Crucible's intersection is local, curated, evidence-first and finishable. The Crucible row is the proposed design, not a shipped capability. ntfy is a notification transport, not a scanner; Home Assistant's Nmap Tracker is the relevant local integration [8].

## 10. MVP slice

**Thin slice, ships first (8–10 days):** scope screen (interface/subnet/gateway, RFC1918 guard, attestation, level bounded by global mode); discovery (neigh + `nmap -sn` + mDNS/SSDP) and deduped inventory; fingerprint (OUI, hostname/mDNS, HTTP/TLS, UPnP) with fragile/gentle mode; config findings (UPnP WAN, Telnet, plaintext admin); 4 curated CVE entries (2 cameras + 2 routers), each with vulnerable/patched/ambiguous fixtures; findings with evidence, confidence, severity, exposure, KEV, remediation; Markdown/JSON report with coverage/limits and redaction; scope/rate/link-loss tests plus a real screenshot.

**M2.5 completion (adds 10–12 days):** ONVIF/RTSP/SMB fingerprints; 8–12 entries (recommended 4 cameras + 4 routers, Q2; NAS if fixtures are ready); Intrusive variants per device; retest; full fixture matrix; Lean guard model; share export with redaction tests.

**Deferred:** default-credential attempts (advisory-only until the owner decides), new destructive entries (the level exists; no content until a reviewed spare-device fixture), IPv6/ULA, multiple VLANs/subnets, DHCP/router imports, internet exposure, firmware download/EMBA, live NVD sync, Nuclei library, topology, WiFi survey, monitoring/agent, mobile/cloud.

**Done (M2.5):** a `/24` fixture audit finishes under 10 minutes on the reference host; no job targets outside the fixture scope; every finding has evidence and a remediation; patched fixtures never produce a vulnerable finding; ambiguous fixtures produce unknown; the share export contains no MAC/serial/hostname; a screenshot and test log are in the proof bundle. **Measures:** confirmed vs likely ratio on fixtures; zero out-of-scope connections; zero crashes on the fragile fixtures; first actionable finding under 5 minutes; a 5-person non-expert comprehension check.

## Sources (checked 2026-12-14)

1. Nmap NSE scripts and legal issues — https://nmap.org/nsedoc/scripts/ ; https://nmap.org/book/legal-issues
2. Nuclei FAQ — https://docs.projectdiscovery.io/tools/nuclei/faq
3. RouterSploit — https://github.com/threat9/routersploit
4. Greenbone background, QoD, feed comparison — https://greenbone.github.io/docs/latest/background ; https://docs.greenbone.net/GSM-Manual/gos-25.0/en/reports.html ; https://greenbone.net/en/feed-comparison/
5. Tenable Nessus Essentials and safe checks — https://www.tenable.com/products/nessus/nessus-essentials ; https://docs.tenable.com/nessus/Content/AdvancedScanSettings.htm
6. Fing app features — https://help.fing.com/hc/en-us/articles/4418790433426-Fing-App-Features
7. Pi.Alert — https://github.com/leiweibau/Pi.Alert
8. Home Assistant Nmap Tracker — https://www.home-assistant.io/integrations/nmap_tracker/
9. Censys internet scanning and NDSS device-search study — https://docs.censys.com/docs/internet-scanning ; https://www.ndss-symposium.org/wp-content/uploads/2025-1924-paper.pdf
10. Portugal, Lei do Cibercrime 109/2009 — https://diariodarepublica.pt/dr/legislacao-consolidada/lei/2009-128879174
11. UK Computer Misuse Act 1990, s.1 — https://www.legislation.gov.uk/ukpga/1990/18/section/1
12. US CFAA, 18 U.S.C. §1030 — https://uscode.house.gov/us/usc/119-134/t18/s1030
13. IEEE OUI registry, NVD feeds, CISA KEV — https://standards.ieee.org/products-programs/regauth/ ; https://nvd.nist.gov/vuln/data-feeds ; https://www.cisa.gov/known-exploited-vulnerabilities-catalog
14. cve-bin-tool limitations and EMBA — https://cve-bin-tool.readthedocs.io/en/latest/README.html ; https://github.com/e-m-b-a/emba
15. endoflife.date and router EOL reference — https://endoflife.date/ ; https://referencesource.org/router-firmware-support-status
16. ONVIF Core Specification and CISA botnet advisory — https://www.onvif.org/onvif/specs/core/ONVIF-Core-Specification.pdf ; https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-113a

## Open questions for the owner

1. Is the per-audit ownership attestation acceptable under the existing "no per-device consent" rule, or should it live only in the project scope field?
2. For the 8-entry completion wave: 4 cameras + 4 routers, or 4 cameras + 4 NAS? Which device classes are actually present in the owner's test lab?
3. Should Intrusive ship a single documented default-credential attempt, or keep default credentials advisory-only until 1.1?
4. Is an ISP-provided gateway in scope for Safe discovery, or excluded entirely because the user may not administer it?
5. Is the report for the homeowner (plain checklist, hostnames visible) or for a small-office evidence bundle (redacted, hashes, methodology)? This changes the default export and copy.
