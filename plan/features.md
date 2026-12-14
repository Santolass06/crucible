# Features

Every feature names how a user reaches it and the test that proves it. A feature
with no proof is not done. Status values: `planned`, `building`, `done`,
`dropped`.

## Core

| Feature | User path | Proof | Status |
|---|---|---|---|
| First-run setup | Launch → Setup | Fresh profile reaches Dashboard; doctor output matches fixtures | planned |
| Toolchain manager | Toolchain | Manifest versions, missing/outdated, install command and source | planned |
| Doctor | Toolchain → Doctor | Tools, adapter capabilities, helper/polkit, BLE, OpenCL, disk, namespaces, remediation | planned |
| App update | Settings → About | Signed release check, changelog, checksum; user confirms; no silent install | planned |
| Uninstall / cleanup | Settings → Data | Default keeps user data; explicit “delete everything” removes projects/evidence/labs/cache/config; system tools only if marked | planned |
| Doctor | Toolchain → Doctor | Adapter, caps, polkit, OpenCL, BLE, disk checks with fixture results | planned |
| Dashboard | Drawer → Dashboard | Renders counts and statuses from a fake backend | planned |
| Projects | Drawer → Projects | Create/select project, scope, targets, runs, evidence, lab sessions, reports; Scratch default | planned |
| Quick run / Scratch | Any tool, no setup | Implicit Scratch project; activity log, history, search; no project wizard; promote items to a project later | planned |
| Global search | Ctrl+K / Search | Global default + project filter; inside a project default to it with “search all”; FTS over projects, targets, runs, findings, evidence, CVE IDs, tools, labs, reports; redaction-aware | planned |
| Teaching review bundle | Project → Export → Review | Read-only HTML + JSON, no executable lab content, redaction by default, teacher/mentor view | planned |
| Command palette | Ctrl+Shift+P | Navigate, switch project, search, safe actions/presets; destructive filtered by Safety Mode with risk badge | planned |
| Terminal | Drawer → Terminal | `echo` round trip, resize, cancel, shell exit | planned |
| Logs | Drawer → Logs | Default metadata audit; configurable full audit (command/output), local 0600, warning; filters/export redact secrets | planned |
| Settings | Drawer → Settings | Persist/restore, invalid input rejected, theme/language switch | planned |
| About/licenses | Drawer → About | Renders upstream commit, GPL-3.0, third-party notices | planned |
| Terms gate | First run | Blocks until `terms_accepted_version` matches `TERMS.md` | planned |
| Quality gate | `scripts/test.sh` | Lint at zero warnings, unit/integration, Playwright + axe, guards, fixtures, link check, screenshot | planned |
| Lean models | `scripts/models.sh` | Safety visibility, job state machine, isolation state machine; differential tests | planned |
| Mutation gate | Sprint gate | `cargo-mutants` on Rust diff; TypeScript mutation runner; survivors reviewed | planned |
| Safety Mode | Settings | Safe/Lab/Destructive for normal-app CVE content only; off by default; persistent badge; audit log; cancels normal jobs above the new mode; lab is separate | planned |

## Network

| Feature | User path | Proof | Status |
|---|---|---|---|
| Attack adapter selection | Settings → Interfaces | USB adapter detected; internal `wlo1` cannot be selected for injection | planned |
| Isolated monitor mode | WiFi → Monitor | External wiphy move; target-only rfkill; `wlo1` default route unchanged; kill -9 recovery | planned |
| Shared adapter mode | WiFi → Shared adapter | Static + monitor + injection probe; action matrix; label “may disconnect”; restore primary link | planned |
| WiFi capability matrix | WiFi | managed → scan; monitor → capture; +injection → deauth/WPS; AP only if proven; no unproven action shown | planned |
| WiFi scan | WiFi | Parse a captured `iw` fixture; APs/security/signal shown | planned |
| Handshake capture | WiFi → Capture | Fake `airodump` CSV/PCAP; handshake verification; clean stop | planned |
| Deauth | WiFi → AP → Deauth | Explicit target and bounded count; broadcast blocked by default | planned |
| WPS | WiFi → WPS | Pixie engine emits `CRUCIBLE:` events against a fake radio; no host `wpa_supplicant` kill | planned |
| MAC changer | WiFi → MAC | Change/restore on a fake interface; shared adapter only if the probe allows it | planned |
| Handshakes | Drawer → Handshakes | Import, verify, rename, export; cracked state persists | planned |
| Hashcrack | Handshakes → Crack / Drawer | Hash type detection; hashcat fixture; cancel; result stored | planned |
| Local network | Drawer → Local network | Fake `nmap -sn`/neigh fixtures; device/port/OS evidence | planned |
| Nmap | Drawer → Nmap | Live fake nmap, metrics, cancel, XML/text export | planned |
| Nuclei | Drawer → Nuclei | JSONL fixture; severity groups; finding evidence; export | planned |
| SearchSploit | Drawer → SearchSploit | JSON fixture; import to Arsenal | planned |
| Hydra | Drawer → Hydra | Arg validation; fake run; cancel | planned |
| Cameradar | Local network → Camera | Static binary detection; fake output; export | planned |
| Metasploit (normal) | Drawer → Metasploit | Raw `msfconsole`, curated presets, live module browser, user module install, `msfvenom`, sessions; no app module filter | planned |
| Metasploit (lab) | Lab → MSF profile | Guided exercises, disposable target, full console, reset; lab target only | planned |

## Content

| Feature | User path | Proof | Status |
|---|---|---|---|
| CVE pack loader | Drawer → CVE Pack | Pack version, SHA-256 and Ed25519 signature verified; bad/old pack rejected | planned |
| CVE list filter | Drawer → CVE Pack | Entries with no variant for the current mode are absent; tested for safe/lab/destructive | planned |
| CVE runner | CVE Pack → entry | Visible variants run per mode; local fixtures give different results | planned |
| Dry-run plan | Any active action | Shows target, argv, side effects and required mode; no fake success | planned |
| Radio lock | WiFi/BLE | One owner per adapter; concurrent requests serialize; cancel releases | planned |
| Teaching result card | CVE/Lab result | Expected vs observed, confidence, evidence hash, remediation, replay | planned |
| CVE evidence | CVE Pack → result | Levels: minimal, standard (default), full, custom; global default + per-run override; full is local 0600 with warning | planned |
| Nuclei templates | CVE Pack / Nuclei | Vendored/pinned templates; single user-downloaded template with digest, banned-string check and uncurated badge | planned |
| Arsenal | Drawer → Arsenal | Template variables validate; malformed template rejected; fake run | planned |
| Wordlists | Drawer → Wordlists | Download fixture, import, normalize, generate, preview | planned |
| GeoMac | Drawer → GeoMac | Pins render; Apple WLoc fixture; KML/CSV export | planned |

## Lab

| Feature | User path | Proof | Status |
|---|---|---|---|
| Lab runner | Drawer → Lab | Rootless Podman network, start/stop/reset, resource limits, target guard | planned |
| Lab catalog | Lab | Tracks, tiers, concept tags, recommended paths; missing installable runtime shows requirement/link; hardware-incompatible entries are hidden | planned |
| Concept labs | Lab → Web/Memory/Crypto/... | T0 → XSS → CSRF → SQLi → SSRF, then other tracks; vulnerable/patched fixtures | planned |
| Recommended path | Lab → Paths | Ordered track with prerequisites and progress; recommended labs marked | planned |
| Lab terminal | Lab → target | Arbitrary commands only inside the disposable target; closed on reset | planned |
| Lab persistence | Lab → target | Cron/unit/SSH-key demo inside the target; reset removes the marker | planned |
| Lab authoring | Lab → Create lab | Template, target, attacker container, walkthrough, patch, detect, expected | planned |
| Lab package import | Lab → Import `.crucible` | Zip validation, checksum, signature, manifest review, no auto-start | planned |
| Lab package export | Lab → Share | Re-pack with checksums and signature; no upload | planned |
| Lab package trust | Settings → Lab packages | Signed key pin; unsigned requires global opt-in or one trust action | planned |
| Lab review | Lab → completed session | Transcript, commands, exploit source, solution, patch/detection notes, screenshots | planned |
| Lab replay | Lab → completed session → Replay | Reset target, fresh run id, same lesson; previous transcript kept | planned |
| Lab learning tabs | Lab → entry | Overview (concept/objectives/prereqs), Guide (hint ladder), Workbench, Review | planned |
| Exploit walkthrough | Lab → entry | Vulnerability/patch diff, exploit source, detection, expected result | planned |
| Lab isolation | Lab | Default: no host/LAN route, host mounts, Docker socket, privileged, host network or unpinned image; orphan cleanup | planned |
| Advanced local lab | Lab → Create lab → Advanced | Global opt-in; host-integrated badge; imported packages require `requires_advanced` + explicit trust | planned |
| Destructive lab | Lab → DoS entry | cgroup limit contains the target; host stays responsive | planned |
| VM lab | Lab → VM entry | Optional QEMU/libvirt; user-supplied ISO checksum; snapshot revert | planned |

## BLE

| Feature | User path | Proof | Status |
|---|---|---|---|
| BLE scanner | Drawer → BLE | Advertisement fixture parsed; RSSI/history; redaction | planned |
| GATT explorer | BLE → Device | Connect to a mock GATT; service/characteristic tree | planned |
| Fast Pair model lookup | BLE → Device | Model ID fixture resolves; unknown model shown as unknown | planned |
| WhisperPair verification | BLE → Fast Pair | CVE-2025-36911 passive/firmware check; no writes | planned |
| BLE privacy levels | Settings → BLE | A: no key persistence, lab HFP local; B: encrypted local keys, lab HFP local; C: encrypted keys + normal HFP + optional user-endpoint upload | planned |
| WhisperPair lab chain | BLE → Safety Mode (Lab/Destructive) | Global mode unlocks the active probe; simulated account-key write; audit log; keys A/B/C policy, never logged/uploaded | planned |
| HFP capture | BLE → Safety Mode (Lab/Destructive) | A/B: lab only, local file, no upload; C: normal/lab, explicit upload to user endpoint, TLS, audited | planned |

## Dropped

| Feature | Why |
|---|---|
| VNC desktop | The host is already a desktop; extra XFCE/Xvfb adds dependencies without value |
| HID attacks | No USB device controller (`/sys/class/udc` absent) on the target laptop |
| USB Arsenal | Same reason |
| Android chroot/QEMU/UML | Native x86_64 tools are faster and use the real hardware |
| APK OTA/account | Linux package updates and GitHub releases replace them |
| Chrome-tabs/NeoLang/Xorg | Android terminal/UI subsystems, not part of the port |

## Expansion candidates

Filled from `research/upstream/feature-expansion.md` after review. Leading candidates:

- Project/workspace model: one folder per engagement, with targets, evidence,
  captures, and reports.
- Retest/diff: run the same checks before and after remediation, show fixed/
  still-vulnerable evidence.
- Report builder: Markdown/HTML/JSON with redaction, evidence hashes, and a
  timeline.
- Nuclei template manager: import, pin, verify, and show template provenance.
- WiFi 6/6E and channel-width controls; monitor-mode channel map.
- BLE advertisement history and GATT explorer (already listed).
- Remote sensor/agent: run a scan from a small remote box over SSH.
- CLI/agent mode: every feature reachable headlessly with `--json`.
- PCAP analysis: handshake/PMKID extraction without re-capturing.
- Credential vault: libsecret-backed, never plaintext, redacted logs.
- Safe-mode policy: block injection/WPS against the internal adapter and
  require explicit target ownership confirmation.
