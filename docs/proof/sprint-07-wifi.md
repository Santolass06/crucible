# Sprint 07 — M3 WiFi isolation proof

Date: 2026-12-15. Reference host: Omarchy/Arch Linux, kernel 7.3.6, external
USB MediaTek MT7612U (`mt76x2u`, `phy0`, permanent MAC masked in artifacts as
`00:c0:••:••:62:5f`), internal RTL8852BE (`wlo1`, default route kept online).
Helper installed for the proof at `/usr/lib/crucible/crucible-helper`
(root-owned 0755); the helper audit and WiFi journal are root-owned 0600 under
`/run/crucible`. No exact host MAC or home SSID is recorded in this repository.

## Real adapter path

- Adapter inventory showed the external USB adapter eligible for isolated mode
  (monitor + `set_wiphy_netns`) and the internal adapter `Internal · protected`
  with only Shared adapter possible. UI displayed adapter MACs masked.
- Selecting the external adapter saved `wifi.json` (0600) with the stable
  fingerprint (permanent MAC, `phy0`, USB path). Starting the session through
  the UI and helper created the named `crucible-attack` namespace with
  whole-wiphy `iw phy phy0 set netns name crucible-attack`. Host `iw dev` then
  listed only `wlo1`; the default route stayed on `wlo1`; a TCP/gateway ping
  (`192.168.1.1`) succeeded before, during and after the session.
- Monitor mode on channel 6 succeeded inside the namespace (`type monitor`,
  channel 6, 2437 MHz). The injection probe (`aireplay-ng --test`) ran in
  about 9 s and reported `Injection is working!`; the UI displayed injection
  proven and rendered the deauth and WPS sections only with the Destructive
  gate messages (Safe mode had no run forms).
- Screenshot `docs/screenshots/m3-wifi-session.png` shows the isolated session,
  channel 6, proven injection gate and gated deauth/WPS, with adapter MACs
  masked and no home SSID.
- A bounded 10 s capture through the UI (`crucible-wifi` job, `capture`,
  `exited`) produced a private user-owned `0600` PCAP (11,127 bytes) and CSV
  (524 bytes) under `handshakes/`, parsed the airodump CSV and stored a
  handshake record with `no-handshake` (the real capture contained beacons from
  neighbours, no handshake). The job log and raw stdout were persisted 0600.
- A MAC change through the helper while in monitor mode (`02:00:00:00:00:99`)
  changed the interface address inside the namespace and set
  `macChanged: true` in the journal. Stopping through the UI logged
  “Session stopped; adapter restored and internal link checked”: namespace
  gone, journal removed, wiphy back in the host namespace and managed, the
  interface down/restored, NetworkManager again seeing the adapter as
  disconnected/unavailable, and `wlo1` connected with the default route and
  gateway probe intact.
- Crash recovery: with a session active through the UI, `kill -9` on the app
  left `crucible-attack` and the helper journal in place while `wlo1` stayed
  online. Relaunching the same data directory made startup detect the stale
  namespace, invoke `netns.recover`, remove the namespace/journal, return the
  wiphy to host managed mode, and show “Doctor refreshed”. `wlo1` stayed
  connected, the default route was unchanged and the gateway probe passed.

Two defects were found by this real-app run and fixed before the final proof:
inventory marked the active session's namespace as stale (now derived from
helper `netns.state`), and stopping while the interface was up in monitor mode
could leave NetworkManager unaware of the returned adapter (now brought down
and switched to managed inside the namespace before move-back; only adapters
that were connected/connecting are unmanaged and handed back). Regression
tests: `inventory_does_not_mark_an_active_session_namespace_as_stale` and
`stop_kills_namespace_tools_returns_wiphy_restores_type_mac_nm_rfkill_and_reg`.

## Hwsim lab handshake, deauth and crack

`mac80211_hwsim radios=3` was loaded for the lab and all three virtual wiphys
were moved into a throwaway `wifi-lab` namespace (removed afterwards). hostapd
2.12 (extracted from the Arch package cache to `/tmp`, not installed) served
SSID `Crucible-Lab` (BSSID `d6:8e:9a:96:2b:93`, channel 6, WPA2-PSK); a
wpa_supplicant client (`ca:91:b2:f0:01:47`) connected; a third radio captured
with `airodump-ng --channel 6 --bssid d6:8e:9a:96:2b:93` while
`aireplay-ng --deauth 3 -a d6:8e:9a:96:2b:93 -c ca:91:b2:f0:01:47` sent
directed deauth; the client reconnected and the 69,267-byte PCAP (1,576
packets) contained the 4-way handshake. The capture was verified and cracked
with the known wordlist (`wrongpassword`, `anotherguess`, `cruciblelabpass`)
producing `KEY FOUND! [ cruciblelabpass ]`. The synthetic capture is committed
as `content/fixtures/wifi/crucible-lab-handshake.cap` (SHA-256
`45d2fcb9b50d39723a427d8b4084dfc1b896588e64dd3d8a1143b102a96eabe2`).

The production helper intentionally refuses virtual/hwsim adapters for isolated
mode, so the lab radio commands above were run directly in the throwaway lab
namespace; the product then imported the capture through the UI, verified it
(`verified`, `1 handshake`, via aircrack-ng `-j` HCCAPX conversion), imported a
three-line wordlist, cracked it with aircrack-ng (`found`, `crack_tool:
aircrack-ng`), and persisted `cruciblelabpass` on the handshake and in
`crack_runs`. Screenshot `docs/screenshots/m3-wifi-handshake-cracked.png` shows
the synthetic lab handshake and cracked state.

## Automated proof

- Gate `scripts/test.sh`: guards self-test, guards, ESLint `--max-warnings 0`,
  Vitest, Vite build, cargo fmt, clippy `-D warnings`, Rust tests, Lean models:
  **279 Rust + 146 frontend = 425 tests**, 5 Rust tests ignored/manual.
- Lean: `proofs/WifiModel.lean` typechecks; `scripts/models.sh` reports
  `models: ok via lean`; 336 truth-table lines match Rust in
  `the_lean_wifi_model_agrees_with_the_rust_policy`.
- Release build `npx tauri build --no-bundle` succeeded with no warnings or
  errors.
- Helper ops tests cover wiphy move, target-only rfkill, regdomain watchdog and
  restore, caps/uid bounding, shared transient monitor, MAC restore, stop,
  recovery, deauth/WPS/capture gating and scan/capture tool plumbing.
- Product lab test `lab_capture_verifies_and_cracks_with_a_known_wordlist`
  verifies and cracks the committed synthetic capture with real aircrack-ng
  (skips when aircrack-ng is absent, as in CI).

## Residual

- Real RF deauth/WPS against a physical lab AP was not exercised (no spare AP;
  hwsim deauth was exercised directly and product deauth/WPS paths are tested
  with helper fakes, capability/gating tests and the WPS fake-radio test).
- Shared adapter mode was not driven on the physical `wlo1` to avoid cutting
  host connectivity; helper transient-monitor/restore tests and UI/model tests
  cover the path.
- `hashcat` and `reaver`/`wash`/`pixiewps` are not installed on the reference
  host; hashcat plan/output parsing and cancellation are tested with fixtures,
  and WPS uses the fake-radio engine test. aircrack-ng is not installed in CI,
  so the lab crack test skips there.
- WPS on real hardware still depends on the external reaver/WPS tool at
  runtime; no online PIN brute force is implemented.
- Full diff mutation testing was not rerun (the Tauri rebuild cost remains the
  recorded blocker from Sprint 06).
- Lean is not installed in CI; CI keeps the explicit models skip.
- Helper packaging, polkit/sudoers installation and boot-time recovery unit
  remain M6 packaging work; the helper was installed manually for this proof.
- A managed adapter MAC may be randomized again by NetworkManager after
  handback; the helper restores the captured original before handback.
