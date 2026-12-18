# Context

## Where we are

Date: 2026-12-17. The repository is public at `Santolass06/crucible`. The
detailed plan is closed (Topics 0–12). M0, M1, M2A, M2B and the full M2.5 Home
Network Audit are implemented and gate-green: shell, settings, Safety Mode,
tool registry, Doctor, adapters, runner, helper self-check, PTY terminal, Nmap
jobs/export, SQLite projects/jobs/search, LAN discovery, Nuclei parser,
SearchSploit/Arsenal, the embedded twelve-entry CVE pack with eight home entries
(4 cameras, 4 routers), mode filtering, a backend Safety Mode gate, redacted
evidence and local history, and the full Home Network Audit. The full audit
adds Safe and Intrusive levels with per-device intrusive opt-in, one reviewed
intrusive Anpviz variant, mDNS/TLS/ONVIF/RTSP/SMB fingerprints, link-loss
cancellation, retest lineage with resolved/open findings, audit/device/finding
search indexing, `jobs.audit_id`/`audit_stage`, private redacted Markdown/JSON
reports and a Lean audit model with a 780-vector differential test. M3 WiFi isolation is implemented and gate-green: adapter fingerprint
selection, isolated whole-wiphy namespace sessions through the root helper,
target-only rfkill, regulatory watchdog/restore, scan, monitor channel, bounded
airodump capture, injection probe, gated deauth/WPS, MAC change/restore,
handshake storage/import/export/verify, wordlists, aircrack-ng/hashcat crack
plans, schema v5 WiFi tables and 0600 evidence, plus a Lean WiFi model and
336-line differential test. Real MT7612U and kill -9 recovery proof is in
`docs/proof/sprint-07-wifi.md` with screenshots
`docs/screenshots/m3-wifi-session.png` and
`docs/screenshots/m3-wifi-handshake-cracked.png`. M4A (Sprint 08) is
implemented and gate-green: embedded Arsenal templates with typed variable
substitution, dry-run preview, confirmation, live Safety Mode gate, persisted
`arsenal_runs` schema v6 and job logs; Hydra dialog with service allowlist,
private wordlist lookup, argv validation, fake-run/cancel proof and output
parser; Cameradar one-host plan, plain-output parser with RTSP userinfo
stripping and private redacted export; project Markdown/JSON report bundle
with SHA-256 evidence manifest and secret redaction. Proof is in
`plan/sprint-08.md` and `docs/proof/sprint-08-m4a.md`. Sprint 09 (remaining M4)
is implemented and gate-green: embedded Metasploit presets and guided
exercises with content guards; raw `msfconsole` PTY via a fixed-argv program
opener with transcript and frontend terminal event buffering; live module
browser and session listing through bounded fixed `-q -x` calls with fixture
parsers; explicit user module install from a folder, `.rb` or `.zip` into a
private 0600 modules directory with no-filter/never-run warning and no job
created; `msfvenom` payload/format/LHOST/LPORT allowlists, exact argv runner
validation, private output directory and SHA-256 verification history; lab
profile with embedded exercises, disposable loopback HTTP target, loopback-only
target guard, transcript/code store, reset target state only and replay with a
new run id; schema v7 adds `msf_modules`, `msf_payloads`, `msf_lab_sessions`.
Proof is in `plan/sprint-09.md` and `docs/proof/sprint-09-msf.md` with
screenshots `docs/screenshots/m4-msf-normal.png`,
`docs/screenshots/m4-msf-modules.png` and `docs/screenshots/m4-msf-lab.png`.
M4B (Sprint 10) is implemented and gate-green: embedded content for eleven labs
(`content/lab/<slug>/` schema `crucible.lab/v1`) plus recommended paths
(`catalog.json`); rootless Podman runner with `--internal --disable-dns`
networks, loopback-only ports, cgroup memory (no swap)/CPU/PID/nofile/tmpfs
limits, `--cap-drop ALL`, `no-new-privileges`, container-netns low-port sysctl,
`podman inspect` isolation guard, nft link-local/gateway drops, health polling,
target guard, pinned-digest image approval/pull, local `--no-cache` variant
builds, stop/restart/reset/replay, orphan cleanup, embedded target shell,
isolation probe and progress checklist; schema v8 adds `lab_sessions` and
`lab_images`; lazy `LabPage` chunk with catalog filters, destructive badges,
image review, workbench, code viewer and session history. The three pilots
(reflected XSS, SQL injection, stack overflow) are live-proven vulnerable/
patched/isolation/reset; PHP2Shell start and cgroup DoS containment, target PTY,
orphan cleanup and real UI image pull approval are live-proven; the other Tier1
CVE content is pinned/guarded but not pulled/exploited live. Proof is in
`plan/sprint-10.md` and `docs/proof/sprint-10-lab.md` with screenshots
`docs/screenshots/m4b-lab-catalog.png`,
`docs/screenshots/m4b-lab-image-review.png`,
`docs/screenshots/m4b-lab-workbench.png`,
`docs/screenshots/m4b-lab-replay.png` and
`docs/screenshots/m4b-lab-shell.png`. M5A (Sprint 11) is implemented and
gate-green: BlueZ `bluer` LE scan with masked device/history UI and 24 h
advertisement retention (schema v9 `ble_devices`, `ble_advertisements`,
`ble_runs`, `geomac_pins`), AD/Fast Pair parser with Google Bloom filter
vectors, embedded 25-key model DB + 2,878-row catalog (KU Leuven WhisperPair,
CC BY 4.0), P-256/AES crypto with Google vectors, read-only GATT explorer,
passive evidence and active public-key KBP probe gated to Intrusive/
Destructive, loopback TCP Fast Pair simulator (vulnerable, patched,
write_ack_only, no_model_id, account_only, extended_response, requires_bond)
with a Destructive-only single-target lab chain (bond, passkey compare, one
account-key write, keys zeroized and never persisted/logged/exported, scope
write gateway), and GeoMac (offline SVG world map, filters, pins, explicit
Apple WLoc lookup via fixed-argv HTTPS curl, atomic JSON import, masked
KML/CSV private exports). Sprint 11 proof is in `plan/sprint-11.md` and
`docs/proof/sprint-11-ble-geomac.md`, code `5497ac0`, CI run 49914887641 green
in 5m13s on `5497ac0`. Sprint 12 (M5A continuation) is implemented and
gate-green: persisted BLE privacy levels A/B/C in settings (account/session
keys never persisted at every level; B/C encrypt kept local HFP recordings
at rest with a private 0600 local recording key; C adds explicit
normal-device HFP in Destructive mode and optional explicit single HTTPS
upload), HFP AG diagnostics via fixed-argv `pactl -f json` with scrubbed env
plus resolved `XDG_RUNTIME_DIR`, source-verified bounded `pw-record` capture
(mono s16, 1–60 s, 4 MiB, private 0600 `create_new`, WAV finalization,
silence rejection, SHA-256, auto-delete unless kept, explicit delete,
cancel on Safety Mode drop/privacy change), schema v10
`ble_hfp_recordings` (no key columns) migrating v9, lazy HFP panel UI with
persistent recording banner/timer and explicit upload form, and the scoped
real BlueZ `Agent1` (never default, explicit deny handlers, target/6-digit
passkey validation, already-paired refusal, abort/unregister cleanup). The
Sprint 12 gate was **391 Rust + 226 frontend = 617 passing tests** (12 Rust
ignored); Sprint 12 proof is in `plan/sprint-12.md` and
`docs/proof/sprint-12-ble-hfp.md` with screenshots
`m5-settings-ble-privacy.png`, `m5-ble-hfp-diagnostics.png` and
`m5-ble-hfp-failclosed.png`; code/proof commit `450566f`, CI run 49933984301
green in 5m4s. M5B (Sprint 13) is implemented and gate-green: the launch lab
library now has 29 embedded labs (six new concept web labs plus twelve Tier 2
CVE labs), capability gates for RAM/CPU/architecture, user-supplied licensed
media and licensing (TeamCity/WebLogic never pulled, acknowledgement stored in
`lab_media_acks`, GitLab hidden on 8 GB hosts, per-variant pinned
`patchedBaseImage`), `.crucible` authoring/test/export/preview/import with
SHA-256 checksums, Ed25519 signatures and pinned signer keys, private 0600
installs, no auto-start, no upload and schema v11 (`lab_packages`,
`lab_trusted_keys`, `lab_media_acks`). The gate is now **403 Rust + 230
frontend = 633 passing tests** (13 Rust ignored); Sprint 13 proof is in
`plan/sprint-13.md` and `docs/proof/sprint-13-lab-library.md` with screenshots
`m5b-lab-authoring.png`, `m5b-lab-user-media.png`,
`m5b-lab-package-preview.png`, `m5b-settings-lab-packages.png` and
`m5b-settings-unsigned-on.png`; CI 49953438999 is green in 5m2s on commit
`ab7bcea` (first run caught a host-budget-dependent catalog test and it was
fixed); CI record run 49954304581 is green in 4m35s on `692526f`. A later
doc-only CI run exposed a pre-existing probabilistic BLE account-key test
(`AccountKey::generate()` + wrong-key decrypt assertion, 1/128 flake); fixed
to a fixed account key in `6e09ac5`, and CI run 49955744520 is green in
3m53s. Six new concept labs are live-proven on
rootless Podman vulnerable/patched/isolation/reset; Tier 2 images remain
pinned/guarded content with explicit pull/patched residuals. Sprint 10 proof code is `7f175e3` and CI
run 49867183672 is green in 4m53s on `7f175e3`; Sprint 09 proof code is
`e46b939` and CI run 49837516695 is green in 3m22s on `e46b939`; Sprint 06 proof is in
`plan/sprint-06.md` with screenshots `docs/screenshots/m2.5-intrusive-review.png`,
`docs/screenshots/m2.5-audit-findings.png`,
`docs/screenshots/m2.5-retest-results.png`,
`docs/screenshots/m2.5-retest-resolved.png`,
`docs/screenshots/m2.5-link-loss.png`, reports
`docs/proof/sprint-06-audit-report.md` and
`docs/proof/sprint-06-retest-report.md`, and the earlier thin-slice proof in
`plan/sprint-05.md`. Sprint 08 proof code is `d532793` and CI run 49486918522
is green in 3m54s on `d532793`. Sprint 07 proof code is `4dd540d` and CI run
49444144020 is green in 4m34s on `4dd540d`. Earlier CI runs: 49378818239 on
`679544f`, 49424927661 on `64b0aaf`. The current 100x/zero-bug impossibility proof for product, Doctor and tests is
at the end of `plan/limits.md` (after Sprint 15, measured on `179b62f`; the
product run migrated a v4 database to v12, warm runs used schema v12, and the
Sprint 15 proof is in `docs/proof/sprint-15-updates-data.md`). CI 50209716258
is green in 6m23s on proof commit `76da1b1`; CI 50171597084 is green in 4m58s
on `179b62f`; CI 50170634018 is green in 4m38s on proof commit `db463fc`; CI 50165461192 is green in 6m17s on `fe92e4f`; CI
50161272268 is green in 4m18s on feature commit `bea9b7a`; CI 50152368853 is
green in 6m0s on proof commit `462a4f2`; CI 50143706806 is green in 5m38s on
`08dab92`; CI 50142695202 is green in 4m30s on proof commit `b73e299`; CI
50036841899 is green in 4m58s on `9b92ded`; CI 49956378649 is green in 3m59s
on `a6da411`. The post-Sprint-13 proof run remains below for history.
Real `msfconsole` and `msfvenom` are absent on the reference host and CI, so
Sprint 09 proof uses fixture/fake binaries plus parser and argv tests; the MSF
lab profile target remains the app-owned disposable loopback HTTP fixture, while
the M4B generic lab runner now exists for container labs. A direct `zip` 2.6.1
dependency (deflate only) was added for user module archives. The
100x/zero-bug proof was rerun after Sprint 13 and is at the end of
`plan/limits.md`; it keeps the prior `bluer`, `p256`, `aes`, `zeroize`,
`async-trait`, `futures-util`, `rand_core`, system `curl`, PipeWire HFP path,
scoped BlueZ `Agent1` and local recording-key handling in the TCB, and adds
`ed25519-dalek` and its curve25519/fiat-crypto crates for `.crucible` package
signatures (300 normal / 467 lock packages). It records 633 passing tests
(403 Rust + 230 frontend; 13 ignored), warm schema v11 startup 133-153 ms
window / 1186-1222 ms paint, fresh v4→v11 first migration 175 ms/1206 ms, and
zero known gate warnings. Tier1
CVE images beyond PHP2Shell (and the pulled Shellshock image used for the UI
approval proof) were not exercised live on the reference host; Spring4Shell,
React2Shell and Shellshock have explicit `patchedRecipe` rebuild notes instead
of a published pinned patched image.
Mutation testing was attempted with `cargo mutants --in-place` on the diff;
the Tauri rebuild cost (tens to hundreds of seconds per mutant) prevented a
complete run, and two partial link-monitor survivors were killed with new unit
tests. No full mutation report is claimed.
Downloaded CVE packs and signature/update verification are not implemented.
Destructive home-audit content, default-credential attempts, HTTPS/SMB/RDP
probes outside the home audit's fingerprint scope, a full IEEE OUI database and
a timestamped token-bucket test remain deferred. M4 (M4A Arsenal execution,
Hydra, Cameradar, reports; Sprint 09 Metasploit normal and lab profiles,
msfvenom and sessions), M4B (Sprint 10: rootless Podman lab foundation,
three live-proven pilots and eight Tier 1 CVE labs) and M5A (Sprint 11: BLE
scanner, GATT explorer, Fast Pair model lookup, WhisperPair verification,
simulator lab chain and GeoMac; Sprint 12: HFP AG diagnostics/capture,
privacy A/B/C and scoped real BlueZ pairing agent) are complete. Sprint 11
proof is in `plan/sprint-11.md` and `docs/proof/sprint-11-ble-geomac.md`
with screenshots `docs/screenshots/m5-ble-safe-simulator.png`,
`m5-ble-gatt.png`, `m5-ble-lab-target.png`, `m5-ble-evidence.png`,
`m5-geomac-map.png` and `m5-geomac-wloc-export.png`; Sprint 12 proof is in
`plan/sprint-12.md` and `docs/proof/sprint-12-ble-hfp.md` with
`m5-settings-ble-privacy.png`, `m5-ble-hfp-diagnostics.png` and
`m5-ble-hfp-failclosed.png`. Sprint 13 (M5B) proof is in `plan/sprint-13.md`
and `docs/proof/sprint-13-lab-library.md` with the `m5b-*` screenshots. M6
(Sprint 14) is implemented and gate-green: Arch package with desktop entry,
icons, AppStream metadata, polkit policy, optional helper-only sudoers and
udev examples, Doctor privilege-setup status and remediation, persisted
English and European Portuguese catalogs (shell, navigation, palette,
first-run, Home, Projects, Toolbox, Settings; dynamic catalog chunks),
install/first-run/isolation/CVE-authoring/safety docs, license audit, release
notes and clean-install proof. Code commits `5ee8b11`, `e07d4bd`, `e546664`;
the gate is now **407 Rust + 235 frontend = 642 passing tests** (13 ignored);
package `artifacts/crucible-0.1.0-1-x86_64.pkg.tar.zst` 6,889,748 bytes
SHA-256 `211f23f9b5ad5aee267e2850324aada850adab42edc7155142d356a8fc532e46`
(binary 13,237,472 bytes SHA-256 `16c2769b52a3661c63e781e73ea07c704e7690d2df58cc2fc29c62f2c5a7fea0`;
helper 2,406,752 bytes SHA-256 `1f674f8827ae3224cf59cf7ae213b0aa2189df46c82076b2e4ae6f9e80d5374f`);
Sprint 14 proof is in `plan/sprint-14.md` and
`docs/proof/sprint-14-packaging.md` (CI run 50142695202 green in 4m30s on
proof commit `b73e299`; post-Sprint-14 100x/zero-bug proof commit `462a4f2`
CI run 50152368853 green in 6m0s) with screenshots `m6-first-run.png`,
`m6-home-doctor.png`, `m6-doctor-setup.png`,
`m6-settings-language.png` and `m6-home-pt-PT.png`. Host-wide `sudo pacman -U`
and interactive polkit authorization remain owner steps because the reference
user has no passwordless sudo and no polkit agent; clean rootfs pacman
transaction plus `gtk-launch` sandbox proof covers install, launcher,
first-run, Doctor and language persistence. The 100x/zero-bug proof was rerun
after Sprint 14 and is at the end of `plan/limits.md` (measured on `08dab92`;
642 passing tests = 407 Rust + 235 frontend; fresh v4-to-v11 first migration
164 ms window / 1319 ms paint, warm schema v11 139-155 ms window / 1269-1283 ms
paint; package counts unchanged at 300 normal / 467 lock Rust packages). It was
rerun again after Sprint 15 on final `179b62f`: 670 passing tests = 422 Rust +
248 frontend (13 ignored); fresh v4-to-v12 first migration 142 ms window / 1268
ms paint (range 142-154 / 1262-1283 ms), warm schema v12 143-189 ms window /
1295-1389 ms paint; package counts unchanged at 300 normal / 467 lock packages,
app dynamic libraries 144 (helper 5), 58,349 Rust lines and 33,362 TS/TSX lines
(40,637 with CSS); gate five runs 18,965-31,127 ms; release build 210,670 ms;
all 41 recorded defects fixed.

Sprint 15 (post-v0.1.0 release lifecycle) is implemented and gate-green:
signed `crucible.signed-update/v1` envelopes verified with the pinned Ed25519
key (`19f2e1f68d653eb7007eeaa5133fc5c5558e148e3b9fdd2bc2073166ce8a93b2`,
fingerprint `bd26765bad87c30b`), local signed CVE pack preview/explicit
install/restore with private 0600 payloads, schema v12 `cve_pack_updates` and
tamper fallback to the embedded pack; a read-only fixed-URL signed app release
check (`packaging/update/release.json`, payload SHA-256
`d8f887a89090766822f06876d9ff9de49f04f7e0b4656e6016e29827989e6881`) with
manual `sudo pacman -U` guidance only; read-only data inventory and explicit
`DELETE` + acknowledgement cleanup that clears all SQLite tables/search index,
WAL/checkpoint/VACUUMs, removes app-owned data/state/config files without
following symlinks, resets settings to defaults and returns to the terms gate
without touching system tools; and embedded About/licenses documents with
upstream commit `7590566`. Gate is **422 Rust + 13 ignored + 248 frontend =
670 passing tests**; release binary 14,204,904 bytes SHA-256
`497243e36ebe1a210c3881024c189fa5d7f13ac28464edebf40608052bfa8e9f`, helper
2,977,768 bytes SHA-256
`d7c47197d7a4c4525dd0b8ac804a0f6e378a1dde1a38b9e3eb74afaca0613c00`; proof in
`plan/sprint-15.md` and `docs/proof/sprint-15-updates-data.md` with screenshots
`docs/screenshots/m7-*.png`. CI run 50161272268 is green in 4m18s on `bea9b7a`,
CI run 50165461192 is green in 6m17s on cleanup fix `fe92e4f` and CI run
50170634018 is green in 4m38s on proof commit `db463fc`. The listed
hardware/tool residuals remain;
v0.1.0 is the first packaged release. Next: owner host-wide install/polkit
agent, Logs/evidence-level UI, then the remaining planned backlog.

## What this is

Crucible is an independent native Linux security workbench for authorized
personal testing, learning, and small-team education. It began as a study of
the GPL-3.0 upstream Android app, but it is no longer a port: the execution
engine, UI, lab, content model, and product intent are its own. Upstream
provenance lives only in `ATTRIBUTION.md` and `THIRD-PARTY-NOTICES.md`.

The product has four surfaces:

- a normal toolkit and CVE pack for real, authorized devices;
- a disposable local lab with full exploits, guided/free play, review/replay;
- lab authoring and signed `.crucible` package sharing;
- Metasploit as a standard external tool, with presets and user modules.

It keeps the network-isolation model, BLE/WhisperPair, and native x86_64 tools.
It adds a global Safety Mode for normal-app CVE content, a Linux toolchain
manager and diagnostics, and no VNC.

## Decisions

1. Stack: Tauri 2, React 19 + TypeScript, Rust backend. See
   `plan/decisions.md` ADR-001.
2. Native execution. No chroot, no QEMU/UML as the tool engine, no Android
   runtime. QEMU/libvirt is optional only for local lab targets. See ADR-002.
3. External WiFi adapter is the attack radio. The internal adapter is never put
   into monitor mode, injection, deauth, or WPS. Attack traffic runs in a
   dedicated network namespace. See ADR-003.
4. BLE / WhisperPair is in scope. Verification is the default; the full chain,
   account-key writes, and HFP capture unlock with the global Destructive/Lab
   Mode. Account keys are never stored or exfiltrated. See ADR-004.
5. CVE content is safe by default and destructive by global toggle. Intrusive
   checks do not ask per target. No malware: no persistence, credential
   exfiltration, ransomware, or autonomous propagation. See ADR-005, ADR-010,
   ADR-011.
6. VNC is out. The host already has a desktop. See ADR-006.
7. Metasploit is exposed as a standard tool: normal use has the raw
   `msfconsole`, presets, `msfvenom` and sessions; the lab profile adds guided
   exercises, disposable targets and walkthroughs. Crucible does not implement
   its own RCE console. See ADR-014.
8. Completed lab sessions are reviewable and replayable. See ADR-015.
9. Privileged execution goes through `crucible-helper`, a root-owned binary
   invoked by `pkexec`; it validates an argv array and runs tools as the invoking
   UID with ambient capabilities. The owner authorized passwordless sudo. See
   ADR-007.
10. React product code bans `useEffect`; one exception file is allowed and named
    in `plan/pitfalls.md`. See ADR-008.
11. English for code, UI, docs, commits, and CVE content; Portuguese only in
    chat. See ADR-009.
12. The port is GPL-3.0, credits upstream, and keeps a provenance commit.
13. A local lab with disposable targets, full exploits and review/replay is in
    scope. See ADR-013.

## Environment (reference host)

- Omarchy / Arch Linux, x86_64 laptop; exact inventory kept private outside the repo.
- Internal WiFi: RTL8852BE (`rtw89`), monitor mode supported; injection not
  guaranteed.
- External WiFi adapter: MT7612U class (`mt76x2u`); modes include managed, AP,
  monitor, IBSS, mesh and P2P. Injection capability is probed, not assumed.
- Internal WiFi: RTL8852BE class (`rtw89`); monitor and AP modes. Shared adapter
  mode requires an explicit opt-in + probe.
- Bluetooth adapter present; `/sys/class/udc` absent, so USB gadget/HID is out.
- `pkexec` available; `hyprpolkitagent` to be installed.
- Tools already present: `nmap`, `aircrack-ng`, `bettercap`. Missing but
  packaged: `hydra`, `hashcat`, `metasploit`, `exploitdb`, `reaver`,
  `macchanger`. `nuclei` and `cameradar` are static amd64 downloads.

## Research inputs

- `research/upstream/cve-candidates.md` — CVE shortlist and pack format (recent/prevalence
  wave being revised).
- `research/upstream/feature-expansion.md` — implemented features, gaps, expansions.
- `research/upstream/whisperpair.md` — protocol and BlueZ port design; the Android engine
  is not a valid CVE test.
- `research/upstream/network-isolation.md` — wiphy move, target-only rfkill, regulatory
  watchdog, recovery.
- `research/upstream/seed-labs-analysis.md` — SEED license (CC BY-NC-SA,
  incompatible), gaps, 28-lab taxonomy and gate-first pipeline.
- `research/upstream/lab-cves.md` — 8 Tier 1, 12 Tier 2, 43 Tier 3/elective labs,
  containment and licensing.
- `plan/cve-selection.md` — installed-base-over-recency policy.
- `research/urban-hack-sentinel-analysis.md` — reuse/reject audit and contracts.
- `research/learning-platforms-analysis.md` — 10 learning ideas, 5 to avoid,
  learning loop and teacher workflow.
- `research/ui-ux-patterns.md` — 15 patterns, 10 anti-patterns, IA, keyboard,
  WCAG and M0/M1 slice.
- `research/visual-design-inspiration.md` — Graphite Ledger direction, tokens,
  layout grammar and brand system.
- `plan/lab.md` — local disposable lab, full exploits, reset, isolation.

## Open questions

- Probe the external MT7612U band/channel matrix and real-RF deauth/WPS against
  a spare lab AP; the injection probe (`aireplay-ng --test`) passed on the
  external MT7612U. The internal RTL8852BE injection remains unknown and must
  be reported, not assumed.
- BLE lab devices available for WhisperPair/HFP testing; Sprint 11 used the
  loopback simulator and real BlueZ scan, and Sprint 12 used real host
  PipeWire diagnostics plus mock/fixture capture, not a physical
  vulnerable/patched accessory or HFP headset. Real RF lab chain, SCO audio
  capture and an external upload endpoint remain owner hardware/session
  tests.
- Whether to publish the package in `omacom/omarchy-pkgs` later.
- Which destructive variants ship in the first pack (BlueKeep active scan,
  CVE-2022-27255 crash probe, SMBGhost crash probe), and their exact warnings.
- M0 implementation is complete; helper packaging, polkit/sudoers wiring and
  boot recovery unit are still open (helper was installed manually for the
  Sprint 07 proof).
- Content ships Safe variants for all twelve entries plus one reviewed
  Intrusive variant (Anpviz CVE-2024-35341 `config-xml-export`, per-device
  opt-in). Destructive content and default-credential attempts still need an
  owner decision and reviewed spare-device fixtures; the engine, policy model
  and UI gate already support the modes and refuse destructive content.
- M2.5, M3 WiFi isolation, M4 (Sprints 08 and 09), M4B (Sprint 10), M5A
  (Sprints 11 and 12: WhisperPair verification/simulator/GeoMac, HFP AG
  diagnostics/capture, privacy A/B/C and scoped BlueZ pairing agent), M5B
  (Sprint 13: 18 new labs, capabilities gates and `.crucible`
  authoring/import/export/signing) and M6 (Sprint 14: packaging/release) are
  complete; post-release Sprint 15 adds signed CVE pack updates, the signed
  release check, explicit local-data cleanup and About/licenses. Remaining
  post-release work includes host-wide install/polkit agent validation,
  Logs/evidence-level UI and the residual items below. Real Metasploit
  binaries must be installed to exercise the normal/lab profiles beyond fixture/fake-binary proof; Tier
  1/2 CVE exploits beyond the live-proven pilots, PHP2Shell containment and
  the six live concept labs must be exercised against pinned images when
  available; WebLogic/SambaCry/Heartbleed keep patched recipes and
  TeamCity/WebLogic require user-supplied licensed media; physical BLE
  accessory/headset tests remain hardware residuals.
