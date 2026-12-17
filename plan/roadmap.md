# Roadmap

The order is dependency-driven: the runner, privilege boundary, and isolation
model come before any module that can touch a network. CVE content is authored
alongside the modules that run it, not as a final dump.

## M0 — Foundation and hardware inventory (3–5 days)

Deliverables:

- Tauri shell, drawer navigation, Material 3 theme, settings, logging.
- Terms gate accepted once, stored as `terms_accepted_version`.
- Global Safety Mode setting (`safe`, `intrusive`, `destructive`), off by
  default, persistent badge and audit.
- Rust `Runner` (argv-only, streaming, cancel), `crucible-helper` with allowlist,
  polkit/sudo integration, tool registry, doctor.
- Adapter inventory: internal vs external, driver, phy, monitor/injection test.
- Network namespace lifecycle skeleton: create, move external phy, enter, stop,
  restore, verify internal link.
- `scripts/test.sh`, guards, first-run setup.

Proof:

- `crucible-helper` rejects shell metacharacters and unknown tools in tests.
- The external adapter moves into the namespace and back; `wlo1` keeps its
  default route and connectivity through the whole test.
- The app opens from the launcher, shows the detected tools, and runs a
  harmless `nmap -sT` against localhost.

## M1 — Terminal, Dashboard, Nmap (4–6 days)

Deliverables:

- xterm.js terminal with PTY, tabs, copy/paste, resize, host shell; explicit
  root-shell path through the helper or an external terminal.
- Dashboard: toolchain, interfaces, capture count, recent activity, quick actions.
- Nmap: profiles, custom flags, live output, metrics, cancel, history, XML/text
  export, root-only flags clearly marked.

Proof:

- Nmap against localhost and a lab host, cancel mid-scan, save and parse XML.
- Terminal survives resize and shell exit; closing the tab kills the child.
- A screenshot of the real window on Omarchy.

## M2 — Local network, Nuclei, SearchSploit, CVE pack loader (5–7 days)

Deliverables:

- Host discovery (`nmap -sn`, neighbour table, mDNS/SSDP/NetBIOS fallbacks),
  device detail, port list, OS/service evidence.
- Nuclei target list, severity filter, JSONL findings, evidence, export.
- SearchSploit query and import into Arsenal.
- CVE pack schema with safe/destructive variants, loader, UI, local fixtures,
  first curated entries. Destructive variants are inert when the global mode is
  off. Status: Sprint 04 shipped the embedded loader, five safe behavioral
  entries, mode filtering, the Rust gate and local history; signed updates and
  intrusive/destructive content remain.

Proof:

- A local test network with mock hosts is discovered; no live external scan.
- Nuclei runs against a deliberately vulnerable local fixture and a patched one;
  findings differ as expected.
- Every CVE entry passes schema and false-positive tests.
- A destructive variant is blocked with the mode off and enabled with it on.

## M2.5 — Home Network Audit (thin slice 8–10 days; full 3–4 weeks)

Deliverables:

- Project-scoped **Home Network Audit** preset: scope, discovery, review,
  findings and report. It is not a fourth Safety Mode; the audit level is a
  recipe bounded by the global mode.
- Hard scope guard: RFC1918 only, `/24` cap, default-route/gateway validation,
  ownership attestation, rate limits, link-loss abort. No public/CGNAT/neighbour
  targets, no attack-all, no credential dictionary.
- Device inventory: ARP/neigh, `nmap -sn`, mDNS/SSDP, OUI, HTTP/TLS, UPnP,
  ONVIF/RTSP/SMB fingerprints; fragile-device gentle mode.
- Curated CVE/config findings with `confirmed`/`likely`/`unknown`, evidence,
  remediation and patched/ambiguous fixtures. First wave 8–12 entries; thin
  slice 4.
- Markdown/JSON audit report with coverage, limits and redaction; retest.
- Data model: `audits`, `audit_devices`, `audit_observations`, `audit_checks`,
  `audit_findings`, `audit_events`; reuse jobs/search/CVE pack.

Proof:

- `/24` fixture audit finishes under 10 minutes; no out-of-scope connection.
- Vulnerable/patched/ambiguous fixtures produce confirmed/safe-or-unknown/unknown.
- Share export contains no MAC, serial or hostname; local evidence stays 0600.
- Scope, rate, link-loss and Safety Mode gating tests; real screenshot.

See `plan/home-audit.md`. The thin slice (Safe, 3 fingerprint families, 4
entries) ships first; intrusive default-credential attempts remain advisory
until the owner answers Q3.

Status: the full M2.5 is done in `plan/sprint-06.md` (thin slice in
`plan/sprint-05.md`): scope guard, attestation, discovery/dedupe with mDNS and
SSDP, HTTP/TLS/RTSP/UPnP/ONVIF/SMB fingerprints, eight home entries in a
twelve-entry pack, reviewed intrusive variants with per-device opt-in, retest
lineage, audit search indexing, audit stage jobs, the Lean audit model and
differential test, link-loss cancellation and redacted reports. Destructive
content and default-credential attempts remain deferred.

## M3 — WiFi attack path and isolation (7–10 days)

Deliverables:

- Interface assignment per function (scan, capture, deauth, WPS), safe mode.
- Monitor mode in the attack namespace; channel control; regulatory domain.
- Scan/AP list, capture with airodump CSV/PCAP, handshake verification,
  deauth with explicit target, WPS engine port, MAC changer.
- Handshake storage, import/export, aircrack-ng and hashcat cracking,
  wordlist picker.
- Cleanup and crash recovery: no monitor interface, no stale namespace, no
  host WiFi interruption.

Proof:

- `research/upstream/network-isolation.md` test matrix: enable monitor, capture for a
  bounded time, deauth a lab AP, stop, restore, verify `wlo1` connectivity.
- A handshake captured in a lab is cracked with a known wordlist.
- A guard fails if code tries to put `wlo1` into monitor mode.

Status: M3 is done in `plan/sprint-07.md` and
`docs/proof/sprint-07-wifi.md`: fingerprint adapter selection, isolated wiphy
namespace sessions, target-only rfkill and regulatory watchdog, shared-adapter
transient monitor path, scan/monitor/capture/deauth/WPS/MAC operations,
handshake storage and aircrack-ng/hashcat crack plans, wordlists, schema v5,
Lean WiFi model and real MT7612U plus hwsim lab proof. Real RF deauth/WPS
against a physical lab AP and physical shared-adapter mode remain explicitly
recorded residuals.

## M4 — Metasploit, Arsenal, Hydra, Cameradar, reports (5–7 days)

Deliverables:

- MSF normal profile: raw `msfconsole`, curated presets, live module browser,
  user module install, `msfvenom`, sessions. Lab profile adds guided exercises,
  a disposable target, walkthrough and reset.
- Arsenal database with template variables, validation, confirmation, logs.
- Hydra dialog and Cameradar scan.
- Report/export pipeline: Markdown/JSON evidence bundle with redaction.

Proof:

- `msfvenom` payload generated and verified; console starts/stops cleanly.
- An Arsenal template with `{IP}`/`{PORT}` runs against a local fixture; a
  malformed template is rejected.
- Report contains the evidence and no secrets when redaction is on.

Status: M4 is done. Sprint 08 (M4A) is in `plan/sprint-08.md`: curated Arsenal
templates and gated execution with `arsenal_runs` schema v6, Hydra dialog with
validated plans and parser, Cameradar plan/parser/redacted export, and the
project Markdown/JSON evidence report bundle. Sprint 09 is in
`plan/sprint-09.md` and `docs/proof/sprint-09-msf.md`: normal profile raw
`msfconsole` PTY, embedded presets, live module browser, explicit user module
install with warning, `msfvenom` allowlist/verification/history, sessions via
fixed argv; lab profile guided exercises, disposable loopback target with
loopback-only guard, transcript/code store, reset and replay; schema v7. Real
Metasploit binaries are absent on the reference host/CI, so proof is
fake-binary plus parser/argv tests. The full Podman lab runner remains M4B.

## M4B — Lab foundation and pilots (3–4 weeks)

Deliverables:

- Rootless Podman lab runner: create `--internal` network, start/stop/reset,
  per-target resource limits, target guard, orphan cleanup.
- Lab UI with catalog, destructive badge, terminal, code viewer, progress.
- Tier 1 containers: Log4Shell, Spring4Shell, PHP2Shell, Vite, React2Shell,
  Jenkins, Shellshock, vsftpd.
- Three pilots: reflected XSS, SQL injection, stack overflow.
- Tracks, tiers, recommended paths; `content/lab/<slug>/` schema, walkthrough,
  patch, detect, expected results.
- Content license policy (SEED link-only; no CC BY-NC-SA content in GPL).

Proof:

- Target starts in under three minutes; exploit works; patched control fails.
- Reset removes containers, network, volumes and ports.
- A lab container cannot reach the host default route or a public IP.
- A DoS lab is contained by cgroups; the host stays responsive.
- The lab runner rejects a public target or a host interface.

Status: M4B is implemented in `plan/sprint-10.md` and
`docs/proof/sprint-10-lab.md`: embedded catalog/eleven labs with schema
`crucible.lab/v1`, rootless Podman runner (`--internal --disable-dns`,
loopback-only publish, cgroup limits, inspect guard, nft drops, target guard),
digest-gated image pull, local `--no-cache` variant builds, stop/restart/reset/
replay, orphan cleanup, embedded target shell, isolation probe, schema v8
(`lab_sessions`, `lab_images`) and the lazy Lab UI. Live proofs cover the three
pilots (reflected XSS, SQL injection, stack overflow), PHP2Shell start and
cgroup memory-hog containment, target PTY, orphan cleanup and real UI image
pull; other Tier 1 exploits remain content-pinned residuals.

## M5 — BLE / WhisperPair and GeoMac (4–6 weeks)

Deliverables:

- BLE scanner with advertisement history, GATT explorer, Fast Pair model
  database, WhisperPair verification.
- Global Safety Mode unlocks the full chain, account-key writes, and HFP
  capture. A `LabSession` limits it to one named device at a time. Keys are
  never persisted or exported.
- GeoMac: map, pin filters, Apple WLoc lookup, KML/CSV export, manual import.

Status: M5A (Sprint 11) is implemented in `plan/sprint-11.md` and
`docs/proof/sprint-11-ble-geomac.md`: BlueZ LE scan, advertisement parser and
history, GATT explorer, embedded 25-key/2,878-row WhisperPair model database,
passive/active WhisperPair verification gated by Safety Mode, loopback Fast
Pair simulator modes, Destructive single-target lab chain with zeroized
unpersisted keys and GeoMac offline map/WLoc/import/KML/CSV. The BLE lab
continuation (Sprint 12, `plan/sprint-12.md` and
`docs/proof/sprint-12-ble-hfp.md`) adds HFP AG diagnostics/capture, privacy
levels A/B/C with encrypted local recordings and explicit user-endpoint HTTPS
upload at C, and the scoped real BlueZ pairing agent; physical headsets and a
physical owned Fast Pair accessory remain hardware residuals.

Proof:

- BLE scan against a known device; advertisement data parsed and stored.
- WhisperPair passive/firmware verification reports evidence; the active chain
  is blocked when Safety Mode is below destructive.
- The protocol engine passes against a Fast Pair simulator and fails closed
  when the model public key is missing.
- GeoMac pins appear on the map and export to KML/CSV.

## M5B — Lab exploit library (4–6 weeks)

Status: implemented in `plan/sprint-13.md` and
`docs/proof/sprint-13-lab-library.md`: 29 embedded labs (remaining six concept
web labs plus twelve Tier 2 CVE labs), capability gates for RAM/CPU/arch,
user-supplied licensed media and licensing, `.crucible` authoring, preview,
signed/unsigned export/import with Ed25519 checksum signatures and pinned
signer keys, schema v11, no upload/auto-start. Six new concept labs are
live-proven vulnerable/patched/isolation/reset; Tier 2 images are pinned/
guarded content with explicit pull/patched residuals.

Deliverables:

- Remaining concept web labs: stored/DOM XSS, CSRF, SSRF, auth/IDOR,
  deserialization.
- Tier 2 containers: Next.js, Tomcat partial PUT, Struts2, OFBiz, GitLab (heavy),
  TeamCity, WebLogic, SambaCry, Heartbleed, Erlang SSH, WordPress, Tomcat
  Tribes.
- Annotated exploit code, vulnerable/patched source diff, detection signature.
- Lab authoring: create, test, export `.crucible`, import with validation and
  signature, attacker container, review/replay.
- Capability gates: RAM/CPU/architecture, user-supplied media, licensing.

Proof:

- Each lab has vulnerable and patched fixtures; the patched run fails.
- Heavy labs are hidden on hosts that cannot run them.
- No proprietary image is redistributed; user-supplied paths are documented.

## Sprint gate

Every sprint closes with `scripts/test.sh`, `scripts/models.sh` and the mutation
report on the diff. Survivors are killed or accepted with a reason; the release
proof bundle is archived.

## M6 — Packaging and release (3–4 days)

Status: implemented in `plan/sprint-14.md` and
`docs/proof/sprint-14-packaging.md`: Arch package with desktop entry, icons,
AppStream metadata, polkit policy, optional helper-only sudoers and udev
examples, Doctor privilege-setup status and remediation, persisted en/pt-PT
catalogs for the core shell, install/first-run/isolation/CVE-authoring/safety
docs, license audit, release notes and clean package/install proof.

Deliverables:

- Arch package, desktop file, icon, polkit/sudo setup, optional udev rule.
- pt-PT and en UI catalogs; English source strings.
- Docs: install, first run, adapter isolation, CVE pack authoring, safety.
- Screenshots, license audit, release notes.

Proof:

- Clean install on the reference host, launch from the app launcher, run the
  doctor, and complete the first-run flow.
- `scripts/test.sh` green from a clean checkout.
- `LICENSE`, `THIRD-PARTY-NOTICES.md`, and upstream provenance present.

## Post-1.0 — update trust and local data lifecycle (Sprint 15)

Status: implemented in `plan/sprint-15.md` and
`docs/proof/sprint-15-updates-data.md`: signed `crucible.signed-update/v1`
envelopes with a pinned Ed25519 key for local CVE pack updates (preview,
explicit install, schema v12 active pack, tamper fallback, restore bundled)
and a read-only fixed-URL signed app release manifest check with manual
`sudo pacman -U` guidance; read-only data inventory and explicit `DELETE`
cleanup returning to first run; embedded About/licenses documents with upstream
commit. No silent download/install and no system tool/package removal. CI
50161272268 green in 4m18s on `bea9b7a`; CI 50165461192 green in 6m17s on
`fe92e4f`; proof CI 50170634018 green in 4m38s on `db463fc`.

## v1.0 scope

v1.0 is the concrete plan: M0–M6, the 28 launch labs, the CVE pack, WiFi,
BLE/WhisperPair, Metasploit, projects/search, review/replay and packaging.
Everything else — additional tracks, 120-concept backlog, cloud/AI labs, VM/radio
tier, marketplace, multi-tenant classroom — is post-1.0 extra, not a release
promise.

## Maintenance after 1.0

Best-effort, no SLA: security fixes first, quarterly CVE/lab review, compatible
schema migrations, documented breaking changes. The 120-concept backlog and the
VM/radio tier are post-1.0 extras.

## Estimates

| Scope | Milestones | Focused effort |
|---|---|---|
| First usable | M0–M1 | ~1.5–2 weeks |
| Core pentest | M0–M3 | ~3–4 weeks |
| Core + lab foundation | M0–M4B | ~7–10 weeks |
| With BLE | M0–M5 | ~9–13 weeks |
| Full lab + BLE | M0–M5B | ~13–19 weeks |
| Release | M0–M6 | ~14–20 weeks |
| VM/radio lab (optional) | M6B | +4–8 weeks |

Estimates assume the owner is available for hardware tests (monitor mode,
injection, BLE) and that package installation is allowed.
