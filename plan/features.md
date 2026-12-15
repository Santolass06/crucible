# Features

Every feature names how a user reaches it and the test that proves it. A feature
with no proof is not done. Status values: `planned`, `building`, `done`,
`dropped`.

## Core

| Feature | User path | Proof | Status |
|---|---|---|---|
| First-run setup | Launch → Setup | Terms gate, first run, doctor output | done |
| Toolchain manager | Toolchain | Read-only detection and versions; install is M2 | building |
| Doctor | Toolchain → Doctor | Tools, adapters, helper, disk, stale namespace, notes | done |
| App update | Settings → About | Signed release check, changelog, checksum; user confirms; no silent install | planned |
| Uninstall / cleanup | Settings → Data | Default keeps user data; explicit “delete everything” removes projects/evidence/labs/cache/config; system tools only if marked | planned |
| Doctor | Toolchain → Doctor | Adapter, caps, polkit, OpenCL, BLE, disk checks with fixture results | planned |
| Dashboard | Home | Scratch, Safety badge, tools/adapters/helper/disk, Doctor, recent jobs, quick actions | done |
| Projects | Projects | Scratch + create/list/select; targets/evidence M2 | building |
| Quick run / Scratch | Any tool, no setup | Scratch job history and search; promote items to a project later | building |
| Global search | Ctrl+Shift+P | FTS5 over projects/tools/jobs/audit/device/finding; palette opens the selected audit; `audit_search_indexes_audit_device_and_finding_without_identifiers`; no MAC/OUI/serial indexed | done |
| Teaching review bundle | Project → Export → Review | Read-only HTML + JSON, no executable lab content, redaction by default, teacher/mentor view | planned |
| Command palette | Ctrl+Shift+P | Navigation, Scratch, Safety Mode, Terminal/Nmap, FTS search results | done |
| Terminal | Toolbox → Terminal | 10 PTY tests incl. background tree kill; real screenshot; safe paste | done |
| Logs | Drawer → Logs | Default metadata audit; configurable full audit (command/output), local 0600, warning; filters/export redact secrets | planned |
| Settings | Settings | Theme, Safety Mode, terms status, data paths; evidence/audit M2 | done |
| About/licenses | Drawer → About | Renders upstream commit, GPL-3.0, third-party notices | planned |
| Terms gate | First run | Blocks until `terms_accepted_version` matches `TERMS.md`; tested | done |
| Quality gate | `scripts/test.sh` | Guards, ESLint, Vitest, build, Rust fmt/clippy/test, Lean | done |
| Performance budgets | `scripts/bench.sh` | Doctor 11.5-13.4 ms cold / 1.3 ms warm, tool detection 10.8-11.9 ms cold / 0.07 ms warm, fast loop 1.3-1.8 s, gate 4.2 s, startup 347-629 ms; floor documented in `plan/limits.md` | done |
| Security invariants | Gate | No generic root runner, strict CSP, no opener, scrubbed env, bounded argv/output/jobs, private settings, no `unsafe` | done |
| Lean models | `scripts/models.sh` | Safety visibility model; `AuditModel.lean` 780-line Rust differential; `WifiModel.lean` isolation state/capability/action theorems + 336-line Rust differential `the_lean_wifi_model_agrees_with_the_rust_policy` | done |
| Mutation gate | Sprint gate | `scripts/mutation.sh` uses `--in-place`; partial run killed two link-monitor survivors with new tests; full diff (795 mutants, 39-176 s rebuild each) not yet completed | building |
| Safety Mode | Settings | Safe/Intrusive/Destructive; persistent badge; backend persistence; no per-action consent | done |

## Network

| Feature | User path | Proof | Status |
|---|---|---|---|
| Home Network Audit | Toolbox → Home audit | Scope guard, attestation, discovery/dedupe, HTTP/TLS/RTSP/UPnP/ONVIF/SMB fingerprints, Safe/Intrusive curated checks, findings and report; synthetic /24 real-app runs in `plan/sprint-05.md` and `plan/sprint-06.md` | done |
| Home audit inventory | Home audit → Review | Gateway/self/unknown flags; randomized MAC is not identity; unknown devices passive until selected; per-device Intrusive opt-in; `selected_device_clones_are_marked_included`, `intrusive_variants_require_an_intrusive_audit_and_per_device_opt_in` | done |
| Home audit report | Home audit → Report | Markdown/JSON; retest lineage, status, coverage and limits; share export redacts MAC/OUI/hostname/friendly name/serial/TLS subject/ONVIF scope/SMB computer; `report_files_are_written_private`, redaction tests | done |
| Home audit full matrix | Home audit | mDNS/TLS/ONVIF/RTSP/SMB fingerprint modules and tests; twelve-entry pack; Anpviz intrusive variant; retest reconciliation; search indexing; audit stage jobs; link-loss cancellation; Lean scope/state/variant model with differential; `plan/sprint-06.md` | done |
| Attack adapter selection | Toolbox → WiFi → Adapter inventory | Stable fingerprint (permanent MAC, phy, USB path) stored 0600 in `wifi.json`; internal `wlo1` and PCI adapters rejected for isolated mode; shared mode requires explicit acknowledgement; `internal_and_pci_adapters_cannot_be_isolated_and_shared_needs_ack`, `wifi_config_round_trips_privately_and_rejects_bad_identity`, `WifiPage.test`, real proof in `plan/sprint-07.md` | done |
| Isolated monitor mode | Toolbox → WiFi → Session → Enable monitor | Whole-wiphy `iw phy ... set netns name` move; target-only rfkill; regdomain watchdog and restore; verifies namespace contains only the attack interface; `isolated_start_moves_whole_wiphy_with_iw_and_never_netdev_netns`, `stop_kills_namespace_tools_returns_wiphy_restores_type_mac_nm_rfkill_and_reg`, `regulatory_change_is_watched_and_restored_before_operations`, `recovery_restores_journal_or_stale_namespace_and_refuses_protected_phy`, real MT7612U proof and kill -9 recovery in `plan/sprint-07.md` | done |
| Shared adapter mode | Toolbox → WiFi → Adapter inventory → Use shared | Explicit acknowledgement and warning label; transient `crucible-mon` monitor interface; injection probe; capability matrix; restore removes transient interface and restores primary link; `shared_mode_uses_transient_monitor_and_restores_primary_link`, `shared_adapter_mac_change_needs_proven_capabilities`, `WifiPage.test` (real shared hardware not exercised to keep `wlo1` online) | done |
| WiFi capability matrix | Toolbox → WiFi | managed → scan; monitor → capture; +injection → deauth/WPS only in Destructive Safety Mode; AP only if proven; unproven actions not rendered; `capability_matrix_hides_unproven_actions`, `the_lean_wifi_model_agrees_with_the_rust_policy`, `model.test.ts`, `WifiPage.test` | done |
| WiFi scan | Toolbox → WiFi → Scan access points | `iw dev <if> scan` inside the isolated namespace with scrubbed env; parser fixture test `parses_iw_scan_fixture_into_aps`; UI table shows BSSID/SSID/channel/signal/security/WPS/clients; scan stage job recorded | done |
| Handshake capture | Toolbox → WiFi → Capture handshake / packets | Bounded `airodump-ng` with `LC_ALL=C.UTF-8`, target BSSID optional, private 0600 PCAP/CSV; CSV parser `parses_airodump_csv_with_clients_and_quoted_ssid`; verification via aircrack-ng `-j` conversion `lab_capture_verifies_and_cracks_with_a_known_wordlist`; real 10 s capture and clean stop in `plan/sprint-07.md` | done |
| Deauth | Toolbox → WiFi → Targeted deauth | Explicit BSSID, client required unless broadcast checkbox is explicitly enabled, count 1–32, channel must match monitor; requires injection probe and Destructive Safety Mode in UI and backend; `deauth_requires_explicit_target_and_bounded_count`, `deauth_refuses_in_safe_mode_before_any_helper_call`, `monitor_capture_probe_deauth_and_wps_are_capability_and_channel_gated`, `WifiPage.test`; lab hwsim deauth capture in `plan/sprint-07.md` | done |
| WPS | Toolbox → WiFi → WPS engine | Bounded WPS exchange emits `CRUCIBLE:` JSON events, redacts PIN/PSK material, requires injection probe and Destructive Safety Mode, never kills host wpa_supplicant/NetworkManager; `wps_events_redact_secrets_and_report_outcome`, `wps_engine_emits_crucible_events_against_a_fake_radio_and_needs_destructive_mode`, `check_wifi_isolation` guard | done |
| MAC changer | Toolbox → WiFi → MAC changer | Changes MAC inside the namespace after monitor setup and restores the captured original on stop; shared mode only when monitor and injection probe passed; `stop_kills_namespace_tools_returns_wiphy_restores_type_mac_nm_rfkill_and_reg`, `shared_mode_uses_transient_monitor_and_restores_primary_link`, `shared_adapter_mac_change_needs_proven_capabilities`; real MAC change/restore in `plan/sprint-07.md` | done |
| Handshakes | Toolbox → WiFi → Handshakes | Private 0600 storage under the data directory; import, verify, rename, export without overwrite, delete; cracked state persists; `handshake_import_export_rename_delete_are_private_and_non_overwriting`, `lab_capture_verifies_and_cracks_with_a_known_wordlist`, `wordlists_and_handshakes_round_trip_with_validation`; real import/verify/crack in `plan/sprint-07.md` | done |
| Hashcrack | Toolbox → WiFi → Handshakes → Crack | Hash type detection; aircrack-ng and hashcat crack plans; hashcat output fixture; cancellation kills the process group; result stored in `wifi_handshakes` and `crack_runs`; `hash_type_detection_and_crack_plans_are_strict`, `crack_plan_and_run_cancel_are_bounded`, `lab_capture_verifies_and_cracks_with_a_known_wordlist`; hashcat binary not installed on reference host, fixture-level proof only | done |
| Local network | Toolbox → Local Network | Private subnet guard; Nmap XML + ARP fixtures; real loopback discovery | done |
| Nmap | Toolbox → Nmap | 13 plan/policy tests; real localhost job; XML parse; cancel path; screenshot | done |
| Nuclei | Toolbox → Nuclei | Severity/argv plan; raw stdout findings; backend plan validation | done |
| SearchSploit | Toolbox → Arsenal | JSON fixture; reviewed import to Arsenal | done |
| Hydra | Drawer → Hydra | Arg validation; fake run; cancel | planned |
| Cameradar | Local network → Camera | Static binary detection; fake output; export | planned |
| Metasploit (normal) | Drawer → Metasploit | Raw `msfconsole`, curated presets, live module browser, user module install, `msfvenom`, sessions; no app module filter | planned |
| Metasploit (lab) | Lab → MSF profile | Guided exercises, disposable target, full console, reset; lab target only | planned |

## Content

| Feature | User path | Proof | Status |
|---|---|---|---|
| CVE pack loader | Toolbox → CVE pack | Embedded `index.json`; builder `--check`; Rust validation; digest; twelve curated entries (eight home: 4 cameras, 4 routers) | done |
| CVE pack signed update | Settings → CVE pack update | Signature/digest/old-app rejection and explicit install; no silent update | planned |
| CVE list filter | Toolbox → CVE pack | `filtered` hides entries/variants by Safe/Intrusive/Destructive; mode gate blocks before a socket | done |
| CVE runner | Toolbox → CVE pack → entry | Twelve entries (thirteen variants incl. Anpviz Intrusive) × vulnerable/patched/ambiguous fixtures; real HTTP engine; no redirects; live Safety Mode + cancellation hooks | done |
| Dry-run plan | Any active action | Shows target, argv, side effects and required mode; no fake success | planned |
| Radio lock | Toolbox → WiFi | Per-state async radio mutex serializes WiFi actions; active job cancellation flag/notify releases the job; `radio_lock_serializes_requests_and_cancellation_releases_the_job`; BLE reuses the pattern when M5 lands | done |
| Teaching result card | CVE/Lab result | Expected vs observed, confidence, evidence hash, remediation, replay | planned |
| CVE evidence | CVE pack → result | Standard redacted evidence: statuses, content type, body SHA-256, labels; no body. Levels full/custom M4 | building |
| CVE run history | CVE pack → Recent checks | `cve_runs` 500-row retention; mode/target/status/confidence; storage tests | done |
| Nuclei templates | CVE Pack / Nuclei | Vendored/pinned templates; single user-downloaded template with digest, banned-string check and uncurated badge | planned |
| Arsenal | Toolbox → Arsenal | JSON store 0600; dedupe/import validation; no execution | done |
| Wordlists | Toolbox → WiFi → Wordlists | Private 0600 local storage; import normalizes/dedupes UTF-8 lines, generate expands seeds with optional 0000–9999 suffixes (bounded 50k), preview and delete; `wordlist_normalization_dedupes_and_generation_is_bounded`, `wordlist_import_generate_preview_and_delete_caps_and_normalizes`; real import in `plan/sprint-07.md` | done |
| GeoMac | Drawer → GeoMac | Pins render; Apple WLoc fixture; KML/CSV export | planned |

## Lab

| Feature | User path | Proof | Status |
|---|---|---|---|
| Lab runner | Drawer → Lab | Rootless Podman network, start/stop/reset, resource limits, target guard | planned |
| Lab catalog | Lab | Tracks, tiers, pilots, M4B preview; runner M4B | building |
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
