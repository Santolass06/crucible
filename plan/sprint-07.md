# Sprint 07 — M3 WiFi isolation

Status: done (gate-green; CI 49444144020 green on 4dd540d; proof in `docs/proof/sprint-07-wifi.md`)
Mode: gate-driven; backend and proof first, UI last

## Goal

Ship the M3 WiFi path: enroll an external adapter by stable fingerprint, move
its whole wiphy into the `crucible-attack` network namespace through the
root-owned helper, scan access points, switch to monitor mode at an explicit
channel, capture bounded PCAP/CSV evidence, probe injection, run bounded
targeted deauth and WPS engine actions only when every gate passes, change and
restore the adapter MAC, store/import/export/verify handshakes, manage local
wordlists, and crack stored handshakes with aircrack-ng or hashcat fixtures.
Shared adapter mode is explicit, unproven capabilities stay hidden, and stop
or recovery always restores the adapter and leaves the internal default link
untouched.

## Scope

- Adapter inventory/selection: stable fingerprint (permanent MAC, phy path, USB
  path), local `wifi.json` selection, external USB wiphy eligible for isolated
  mode only when monitor and `set_wiphy_netns` are advertised, the default-route
  interface and PCI/onboard adapters rejected for isolation, internal adapter
  selectable only as explicit Shared adapter with the warning that connectivity
  may drop.
- Helper verbs: `netns.start`, `netns.monitor`, `netns.scan`, `netns.probe`,
  `netns.capture`, `netns.deauth`, `netns.wps`, `netns.mac`, `netns.stop`,
  `netns.recover`, `netns.state`; typed fields only, no ifname/phy from client
  for operations, allowlisted tool argv built by the helper, `PKEXEC_UID`/
  `SUDO_UID` drop, only `NET_RAW`/`NET_ADMIN` caps, target-only rfkill,
  watchdog regdomain check and restore, root journal, audit JSONL.
- Isolation lifecycle: `host -> preparing -> isolated -> monitor -> running ->
  stopping -> restoring -> host` plus recovery; journal atomic writes;
  `iw phy <phy> set netns name crucible-attack` (never netdev move); all wiphy
  interfaces down before move; host verification after start and stop; stop
  kills namespace processes, returns wiphy to managed inside the namespace,
  restores type/MAC/NM/rfkill/reg, deletes namespace; recovery from stale
  namespace/journal and app-start recovery; kill -9 test.
- Shared adapter: static probe, transient `crucible-mon` monitor interface,
  injection probe, capability matrix; restore removes transient interface and
  restores primary link.
- WiFi operations: `iw scan` parser; monitor channel control; bounded
  `airodump-ng` capture (`LC_ALL=C.UTF-8`), CSV parser and handshake
  verification via aircrack-ng `-j` conversion; targeted deauth with explicit
  BSSID/client, bounded count, broadcast only by explicit flag; injection probe
  gate; WPS engine port that emits `CRUCIBLE:` JSON events (redacts PIN/PSK)
  and never kills host wpa_supplicant/NetworkManager; MAC change and restore.
- Safety Mode: deauth and WPS are availability-impacting and require global
  Destructive mode in backend and UI; lowering the mode stops active WiFi
  actions and restores the adapter. Capability matrix hides actions not proven.
- Handshakes and cracking: private 0600 handshake storage under the data
  directory, import/export/rename/delete/verify, hash type detection,
  aircrack-ng/hashcat crack plans, real synthetic-lab crack test, cancel and
  persisted cracked state.
- Wordlists: private 0600 import with normalization and size caps, local
  generation (seeds + digits), preview, delete.
- Storage: schema v5 adds `wifi_handshakes`, `wordlists`, `crack_runs`; v4->v5
  and v3->v5 migrations preserve existing rows; WiFi stage jobs recorded with
  tool `crucible-wifi`.
- UI: Toolbox -> WiFi with Adapter & session, Handshakes and Wordlists tabs;
  capability-gated capture/deauth/WPS, session status, scan/capture results,
  WPS event console, shared warning, destructive gate, masked adapter MACs,
  recovery button.
- Lean and differential: `proofs/WifiModel.lean` models the isolation state
  machine, capability matrix and action gates; 336-line Rust differential test.

## Non-goals

- Multi-adapter channel leasing, rogue AP mode, online WPS PIN brute force,
  wardriving/upload, PMKID active attacks, BLE, lab runtime.
- Real hardware injection capability claims beyond the observed MT7612U probe.

## Contracts

Helper JSON verbs are typed and reject unknown fields. The app-side backend
always validates the adapter fingerprint against live sysfs before calling the
helper. `wifi_capture`, `wifi_deauth` and `wifi_wps` require an active isolated
or shared session and monitored capabilities; deauth/WPS also require
Destructive mode. All file outputs are user-owned and 0600/0700.

## Proof

- Gate: `scripts/test.sh` green: guards self-test, guards, ESLint
  `--max-warnings 0`, Vitest, Vite build, Rust fmt, clippy `-D warnings`, Rust
  tests, Lean models. **279 Rust + 146 frontend = 425 tests** (5 Rust
  ignored/manual). Release build `npx tauri build --no-bundle` no warnings.
- Lean: `proofs/WifiModel.lean` typechecks; `scripts/models.sh` reports
  `models: ok via lean`; `the_lean_wifi_model_agrees_with_the_rust_policy`
  compares 336 truth-table lines with Rust phase/capability/action gates.
- Rust proof: helper ops tests cover whole-wiphy move, target-only rfkill,
  regulatory watchdog/restore, cap/uid bounding, shared transient monitor,
  stop/recovery, capture/deauth/WPS gating, scan/capture tool argv; policy
  tests cover MAC/BSSID/channel/duration/deauth validation, iw scan and
  airodump CSV parsers, handshake verification, hash type/crack plans,
  wordlist normalization/generation and WPS redaction; storage tests cover v3/v4
  migrations and handshake/wordlist/crack round trips; `lab_capture_verifies_and_cracks_with_a_known_wordlist`
  imports, verifies with aircrack-ng `-j` and cracks the committed hwsim lab
  capture with a known wordlist; `radio_lock_serializes_requests_and_cancellation_releases_the_job`,
  `inventory_does_not_mark_an_active_session_namespace_as_stale`.
- Frontend proof: `src/features/wifi/model.test.ts` and
  `src/pages/WifiPage.test.tsx` cover capability hiding, Destructive gate,
  broadcast-off default/client requirement, internal adapter isolation refusal,
  shared acknowledgement and warning, and no capture before monitor proof.
- Guard: `check_wifi_isolation` rejects `airmon-ng check kill`, global
  `rfkill unblock all`, `pkill`/`killall`, netdev `ip link ... netns` moves,
  `wlo1` monitor shortcuts, `iw reg set` outside helper ops, and requires the
  helper's setpriv/capability args; guard self-test mutates a fixture.
- Real app/hardware proof (`docs/proof/sprint-07-wifi.md`): MT7612U selected by
  fingerprint, isolated namespace with `wlo1` route and gateway probe intact,
  monitor channel 6, injection probe passed in ~9 s, real 10 s capture stored
  0600 user-owned PCAP/CSV and verified as `no-handshake`, MAC changed and
  restored, stop restored managed wiphy/NetworkManager/journal deletion and
  `wlo1` connectivity, kill -9 recovery restored the adapter on relaunch.
  Hwsim lab: hostapd + wpa_supplicant + airodump-ng + targeted aireplay-ng
  deauth captured a WPA2 handshake (`content/fixtures/wifi/crucible-lab-handshake.cap`,
  SHA-256 `45d2fcb9b50d39723a427d8b4084dfc1b896588e64dd3d8a1143b102a96eabe2`);
  the app imported it as `verified/1 handshake`, imported a 3-line known
  wordlist, cracked it to `cruciblelabpass` and persisted `found`.
  Screenshots: `docs/screenshots/m3-wifi-session.png` (masked adapter MACs,
  isolated monitor, proven injection, Safe-mode Deauth/WPS gate messages) and
  `docs/screenshots/m3-wifi-handshake-cracked.png` (synthetic lab handshake
  with verified status and cracked passphrase).
- Real-run defects fixed before the final proof:
  `inventory_does_not_mark_an_active_session_namespace_as_stale` (inventory
  marked an active session's namespace stale) and
  `stop_kills_namespace_tools_returns_wiphy_restores_type_mac_nm_rfkill_and_reg`
  (stopping while monitor interface was up could leave NetworkManager unaware
  of the returned adapter; stop now brings the interface down and sets managed
  inside the namespace before move-back, and only unmanages adapters that were
  connected/connecting).
- CI: run 49444144020 is green in 4m34s on code/proof commit `4dd540d`.

## Residual

- Real RF deauth/WPS against a physical lab AP was not exercised; hwsim lab
  deauth was exercised directly and product deauth/WPS paths are covered by
  helper fake tests, gating tests, model/differential and the WPS fake-radio
  test.
- Shared adapter mode was not driven on physical `wlo1` to keep host
  connectivity; helper transient monitor/restore and UI/model tests cover it.
- `hashcat` and `reaver`/`wash`/`pixiewps` are absent on the reference host;
  hashcat plan/output parsing and cancellation are fixture-tested; WPS engine
  is fake-radio tested. aircrack-ng is absent in CI, so the lab crack test
  skips there.
- Full diff mutation report not completed (Tauri rebuild cost remains the
  Sprint 06 blocker); Lean not installed in CI (explicit skip).
- Helper packaging, polkit/sudoers installation and boot-time recovery unit
  remain M6; helper was installed manually for the proof. A managed adapter MAC
  may be randomized by NetworkManager after handback.
