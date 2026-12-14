# Feature inventory and expansion plan

Subject: StrykerOSS 6.5.1 (`versionCode 651`) at `/work/upstream/strykerapp`,
upstream commit `7590566` (2026-10-17), GPL-3.0. Analysis date: 2026-12-13.
The repository README still says 6.0; the Gradle build and
`stryker_manifest.json` say 6.5.1. Read-only analysis: no upstream code was
changed.

Scope of the source: 331 Java files / 74,480 lines under `app/src/main/java`,
142 layout XMLs, plus `terminal/` (17,601 lines of Java + Kotlin), `NeoLang/`,
`NeoTermBridge/`, `chrome-tabs/` and `Xorg/`. There are no product tests: the
only test file in the tree is `Xorg/src/test/java/com/stryker/terminal/ExampleUnitTest.java`,
and `.github/workflows/android.yml` only runs `./gradlew build`.

The target is the Linux port described in `AGENTS.md` and `plan/architecture.md`:
Tauri 2 + React/TypeScript + Rust, native x86_64 tools, external injection
adapter, BLE in scope, no VNC, no USB gadget/HID, no chroot or VM.

No Android device was used for this analysis; runtime behavior is inferred from
the code paths and defaults at commit `7590566`. Line numbers refer to that
snapshot.

---

## 0. Executive summary

StrykerOSS is not a scanner. It is a Material 3 orchestration shell around
Linux tools, plus four native engines:

| Native piece | File | What it actually does |
|---|---|---|
| `ScanWifi` | `wifi/ScanWifi.java` | Runs `iw dev <if> scan` and parses BSS/SSID/signal/channel/WPS text |
| `CaptureInfo` | `handshakes/CaptureInfo.java` | Parses pcap EAPOL to classify handshake vs PMKID vs empty |
| `HashCracker` | `hashcrack/HashCracker.java` | CPU dictionary attack for nine fast hash types |
| `NonRootScanner` | `localnetwork/nonroot/NonRootScanner.java` | mDNS/SSDP/NetBIOS/SNMP/rDNS/TCP-connect discovery without root |

Most other actions build a shell string and run it inside the Debian chroot
(`Core.EXECUTE` / `chroot_exec`), or inside a QEMU/UML guest over SSH
(`engine/GuestExec.java`). The exceptions use Android APIs directly:
`WifiManager` for the PSK association brute and gateway info, `BluetoothGatt`
for WhisperPair, and audio APIs for HFP. The product value is the workflow and
the domain model, not the tool invocation.

The most important finding for the port: **upstream has no engagement data
model**. There is no project, no run, no stable finding identity, no evidence
record and no report. State is scattered across one `EncryptedSharedPreferences`
file (`Core`), one optional SQLite log database (`logger/LogStore.java`), a few
JSON strings in preferences (`sites`, `bssids`, `exploits`, `last_network_scan`,
`geomac_pins_v2`) and files under `/sdcard/Stryker`. Every expansion that
matters — retest/diff, reporting, attack graph, scheduling, CLI, collaboration,
remote sensors — is blocked by that gap, not by missing tools. The port should
treat the project/run/evidence model as substrate, not as a later feature.

A second finding: several behaviors must not be carried over. Examples with
file evidence:

- MSF modules auto-run when the runner opens (`metasploit/ExploitLaucnher.java`
  calls `launchExploit()` from `onViewCreated`, ending in `run -j`).
- An empty success pattern marks the first output line as success
  (`exploithub/utils/BasicExploitLaunch.java` uses `line.contains(pattern)`;
  `arsenal/RunExploitSheet.launch()` passes an empty string when none is set).
- `Core.getExploits()` seeds four entries as a side effect but returns the list
  built before seeding, so the first "check vulnerabilities" on a fresh install
  dispatches blank exploit commands (`utils/Core.java:428–468`).
- The download/install paths fetch "latest" from GitHub/SecLists with no
  version and no checksum (`install/InstallService.java`, `wordlists/WordlistDownloader.java`).
- Saved WiFi passwords are exported as plaintext CSV (`dashboard/WiFiHistoryFragment.java`).
- Every log line has MAC addresses masked, regardless of the `hide` setting
  (`logger/LogStore.java:134`), so the setting is not a policy — it is a display
  toggle plus an unconditional log filter.

Recommended order, in one line each:

1. Build project/scope + jobs + evidence + safe mode + vault + import first;
   they are the substrate every later feature writes through.
2. Ship the first usable loop on M0–M2: Nmap (XML), non-root LAN discovery,
   Nuclei (stable IDs), CVE pack basics, report v1.
3. Make WiFi trustworthy on M3: modern scan model (6 GHz/WPA3/width/PMF),
   isolated capture/deauth/WPS, PCAP analysis, hashcat, vault-backed PSKs.
4. Add the identity modules on M4–M5: BLE GATT/WhisperPair, GeoMac tracks,
   SMB/RDP, cameras, retest/diff, attack graph, MSF check-first.
5. Drop VNC/HID/USB gadget/VM/NetCut/OnlineHashCrack; gate deauth, WPS and MSF
   execution behind scope and explicit consent.

This report is organized as: module inventory (what exists and what to do with
it), cross-cutting gaps, expansion portfolio with value/effort/dependency/risk/phase,
prioritization, what not to port, and a first backlog.

There are no `TODO`/`FIXME`/`XXX` markers in the app sources; the gaps described
below are architectural, not annotated. Paths in the module sections are
relative to `app/src/main/java/com/zalexdev/stryker/` unless stated otherwise.

Legend for verdicts: **Keep** = port the behavior, **Change** = port the
workflow but replace the mechanism, **Drop** = do not port.

### Verdict at a glance

| Module | Verdict | Phase in the port |
|---|---|---|
| Dashboard | Change | MVP |
| WiFi scan/capture/deauth/WPS | Change, selective keep | Core (M3) |
| Handshakes/cracking | Keep with changes (hashcat) | Core (M3) |
| MAC changer | Keep with changes (attack adapter only) | Core (M3) |
| WhisperPair BLE | Keep, lab-gated | Core (M5) |
| Local network | Keep with changes (drop NetCut) | MVP (basic M2), Core (enumeration) |
| Nmap | Keep with changes (XML/model) | MVP (M1), Core (M2) |
| Nuclei | Keep with changes (IDs/evidence) | MVP (basic M2), Core (manager) |
| Arsenal/SearchSploit | Change (content, argv) | Core (M2–M4) |
| Metasploit | Change (check-first, no auto-run) | Core (M4) |
| GeoMac | Keep with changes (CSV/tracks/consent) | Core (M5) |
| Core manager | Change (toolchain/Doctor) | MVP |
| Terminal | Drop emulator; rebuild xterm.js | MVP (M1) |
| Wordlists | Keep (pin/checksum/rules) | Core (M3) |
| Hashcrack | Change (hashcat) | Core (M3) |
| SearchSploit | Keep read-only (packaged DB) | Core (M2) |
| Hydra | Keep with changes (vault/quoting) | Core (M4) |
| Cameradar | Keep with changes; add ONVIF | Core/Later (M4–M5) |
| Settings | Change (typed, scoped) | MVP |
| Logs | Keep UX, change model (JSONL/audit) | MVP |
| App intro/OTA/account | Drop, replace setup/content updates | MVP |
| VNC/HID/USB Arsenal | Drop | — |

---

## 1. Module inventory

### 1.1 Dashboard

**Implemented.** `dashboard/Dashboard.java` is a configurable tile grid
(`tools()` has 17 tools, each toggled by `dash_tool_<key>`), two counters
(`getSavedNetworks().size()`, `getLastNetworkScan().size()`), a chroot/VM status
card, a VM card with CPU/RAM sparklines (`utils/SparklineView.java`,
`utils/AuroraView.java`, `engine/VmStatsCollector.java`), saved-network history
(`dashboard/WiFiHistoryFragment.java`, `StoredAdapter.java`), news
(`NewsFragment.java`), first-run TapTarget hint, diagnostics ZIP
(`engine/Diagnostics.java`), promo dialogs (`utils/PromoDialogs.java`) and a
terminal shortcut.

**Limits and bugs.** The counters are totals with no time dimension: the last
LAN scan overwrites the previous one (`Core.saveLastNetworkScan` writes a single
`last_network_scan` key, `utils/Core.java:1372`). There is no recent activity,
no job state, no finding count. Saved networks are read from encrypted
preferences, so the dashboard fails closed if the keystore is unavailable. The
VM card is Android/QEMU-specific. News and promo dialogs are product marketing,
not assessment features.

**Android coupling.** `Fragment`, `Handler`, `Intent` to `NeoTermActivity`,
`TapTargetView`, Lottie, View-based sparklines, `Build` info.

**Port.** Change. Keep the tile-grid customization and quick actions. Replace
the VM card with *job/queue status, adapter health, active project, recent
findings, toolchain problems*. Add an activity timeline and a "continue where
you left off" row. Drop news/promo/VM stats.

### 1.2 WiFi scan, deauth, capture, WPS

**Implemented.** `wifi/Wifi.java` owns the scan and the three mass attacks;
`wifi/ScanWifi.java` parses `iw`; `wifi/WiFIAdapter.java` owns per-AP attacks;
`wifi/attack/AttackMonitor.java` + `AttackKind.java` + `AttackStage.java` +
`AttackMetric.java` render a live attack console with stages, metrics, a
sparkline rate graph and a stop hook.

Scan path (`Wifi.scan`): rootless attaches the USB adapter to the guest, waits
up to 30 s for the interface, adopts the first interface if the configured one
never appears, runs `rootlessPrepWifi` (which includes `pkill wpa_supplicant`),
then `ScanWifi`; rooted probes `WifiDriverProbe` first and offers the guest setup
when the Android kernel lacks a driver. The scan scans up to five times at 3 s
intervals, merges saved PSK/PIN by BSSID, and optionally records every BSSID in
GeoMac when `geomac_bg_scan` is on.

Per-AP actions (`WiFIAdapter.newWifiDialog`): Pixie Dust, PSK bruteforce,
handshake capture, PIN bruteforce, custom PIN, common PINs, null PIN, deauth;
the PMKID card only explains that PMKID is included in handshake capture.

Attack implementations:

- Pixie: `python3 -u /CORE/PixieWps/pixie.py -i <if> -K -F -b <bssid>`.
- PSK bruteforce: Android `WifiManager.addNetwork` + `Thread.sleep(6000)` per
  candidate, then delete the network (`WiFIAdapter` type 2). This is roughly
  ten associations per minute and cannot test WPA3.
- Handshake: targeted `airodump-ng <if> -w ... --output-format pcap -c <ch>
  --bssid <bssid>`, `aireplay-ng -0` bursts with quiet periods, capture
  verification through `CaptureInfo` and `aircrack-ng`, then move to
  `Stryker/captured/HS_<SSID>_<time>.cap` (`Wifi` type 3 / `WiFIAdapter`).
- Mass handshake: `airodump-ng` all channels with pcap+csv, CSV client/AP
  parsing, **`mdk4 <if> d` broadcast deauth** while capturing, then one
  `MassHS_<n>_<time>.cap` (`Wifi.runHS`, around line 947).
- Mass deauth: `mdk4 <if> d` with no target and no count (`Wifi.runDeauth`).
- WPS PIN: `pixie.py -B` brute with a resume PIN stored under `<bssid>_pin`;
  custom PIN; generated/common PIN list via `WPSpin().getList`; null PIN.
- Interface control: `utils/MonitorManager.java` with per-USB custom monitor
  commands stored in preferences, internal `wlan0`/`swlan0` MTK `con_mode`
  hacks, `airmon-ng`, and `airmon-ng check kill` in the rootless path.

**Limits and bugs.**

- The scan parses only BSS/SSID/signal/channel/WPS/model; no security type,
  AKM, PMF, width, band, BSS load, 802.11k/v/r, or 6 GHz. `WiFINetwork.getIs5hhz()`
  is literally `channel >= 18` (`custom/WiFINetwork.java:62`).
- `ScanWifi.parsewifi` advances only when `count == 4` and requires a `BSS`
  line containing `wlan`; `parseWifiLenient` is a fallback for guest output.
- PSK bruteforce is an Android association test, not an offline verification;
  no handshake is used and the fixed 6 s sleep is both slow and fragile.
- Mass handshake and mass deauth are broadcast and unbounded. `runHS` and
  `runDeauth` do not ask for target ownership, a duration or a packet budget.
- `Core.rootlessPrepWifi` runs `pkill wpa_supplicant` and
  `MonitorManager.enableMonitorModeRootless` runs `airmon-ng check kill`
  (`utils/Core.java:1575`, `utils/MonitorManager.java`). On a Linux host this
  would kill the management link; the port must never invoke these.
- Monitor mode can be left on after crashes; there is no startup recovery.
- No scan history, no per-session client timeline, no export of scan results.
- The WPS model heuristic is split across `assets/routes.txt` (114 router
  models) and `assets/pixie_verified.txt` (375 verified models), used by
  `Core.checkModel` / `isPixieVerified`; the provenance of these lists is not
  recorded.

**Android coupling.** `WifiManager`, `UsbManager`, `Build`, `Activity`, Lottie,
foreground services, `svc wifi`, MTK sysfs, `su`, guest SSH.

**Port.** Change, selectively keep. Keep the scan → select → attack workflow and
the `AttackMonitor` vocabulary (stages/metrics/console) as the design for Rust
jobs. Keep Pixie Dust, WPS PIN, targeted deauth, handshake capture and MAC
changing, but re-implement them on `iw` + `nl80211` inside the attack namespace,
with explicit target, bounded deauth count/duration, and a monitor-mode
recovery check. Drop mass broadcast deauth and the `WifiManager` PSK brute.
Replace the guest-driver workaround with a Linux adapter capability report and
a clear "this adapter cannot inject" verdict.

### 1.3 Handshakes and cracking

**Implemented.** `handshakes/HandshakeStorage.java` lists
`/sdcard/Stryker/captured`, imports multiple documents with suffixes
`.cap .pcap .pcapng .hccapx .hc22000 .22000 .ivs .csv`, groups by day, shows
total/cracked/size, shares all. `HandshakesAdapter.java` shows per-capture kind
(handshake, PMKID, empty), rename/share/delete, copy password, upload to
OnlineHashCrack and inline cracking. `CaptureInfo.java` parses classic pcap
magic, link types 105/127, EAPOL message numbers and the PMKID KDE, capped at
400,000 packets. `handshakes/utils/BruteHandshake.java` runs
`aircrack-ng -w <wordlist> [-b <bssid>] <capture>`, parses progress/time, sends
notifications with a stop receiver (`BruteStopReceiver.java`), and records
FOUND/FAILED/MISSED/CANCELLED in `CrackOutcome.java`; `BruteJobs.java` keeps
running jobs across screen changes.

**Limits and bugs.**

- Cracking is **aircrack-ng only**. The README says Hashcat; no `hashcat`
  invocation exists in the tree. `BruteHandshake.command()` is the proof.
- `.pcapng` is accepted by the picker but `CaptureInfo` only knows classic pcap
  magic, so pcapng imports are labelled unreadable. `.hccapx`, `.hc22000` and
  `.22000` are likewise unreadable by `CaptureInfo`, and aircrack-ng does not
  consume hc22000 — importing those formats is misleading.
- No metadata persistence: SSID/BSSID/kind come from the filename and a
  re-parsed cache; rename changes the filename, not a record.
- No hash, no chain of custody, no tags, no project association, no retest.
- OnlineHashCrack upload sends the capture and an email address to a third
  party via `https://api.onlinehashcrack.com` (`HandshakesAdapter` around
  line 464). This is a privacy decision, not a default.
- No batch queue UI beyond one job per capture; `BruteJobs` is in-memory.

**Android coupling.** FileProvider/share intents, notifications, SAF import,
`Activity`, foreground execution.

**Port.** Keep with changes. Keep `CaptureInfo` semantics (port to Rust with
fixtures), the handshake library, and the outcome states. Replace the cracker
with `hashcat -m 22000` (and `aircrack-ng` as fallback), add `hcxpcapngtool`
conversion, store capture metadata in SQLite, hash every artifact, and make
third-party upload opt-in and out of MVP. Attach captures to a project and a
BSSID asset.

### 1.4 MAC changer

**Implemented.** `macchanger/MACChangerFragment.java` lists interfaces, reads
current and permanent MAC, uses random MACs with OUI presets (Apple, Intel,
Samsung, Huawei) or a random locally-administered address, validates the format,
runs the Android `changemac` script for `wlan0`/`swlan0` or `macchanger` for
other interfaces, waits for reassociation on Android 12+, and stores pending
state. `MACChangerInline.java` is a `PROCESS_TEXT` share target.

**Limits and bugs.** The README claims "persistent profiles"; the code stores
only the last input (`macchanger_mac_input`), pending MAC and busy flag — there
is no profile list. `runMacchangerBinary` does `ip link set down`, `macchanger`,
`ip link set up` without coordinating NetworkManager, so the manager can
reapply the original MAC. The UI offers the internal radio, which is exactly
what the port forbids.

**Android coupling.** `ConnectivityManager`, `Build.VERSION`, MTK/vendor
`changemac`, `PROCESS_TEXT`.

**Port.** Keep with changes. Scope it to the attack adapter; save named MAC
profiles; restore on stop; verify the MAC after reassociation; never touch the
management interface. Use `ip link set dev <if> address` or `macchanger` with
NetworkManager `managed no` in the namespace.

### 1.5 WhisperPair (BLE / Fast Pair)

**Implemented.** `wpair/WpairFragment.java` is the hub: BLE scan with a Fast
Pair filter or all BLE, stats, filters, disclaimer gate, per-device actions.
`WpairScanner.java` filters service UUID `0000fe2c-...`, parses 3-byte model
IDs, pairing mode and account-key-filter advertisements, RSSI and last-seen.
`VulnerabilityTester.java` writes a 16-byte KBP request (message `0x00`,
`0x11`, address, random salt) and classifies GATT status as VULNERABLE or
PATCHED. `FastPairExploit.java` implements the full chain: ECDH P-256 key
generation, model-ID read, notifications, four strategies (`RAW_KBP`,
`RAW_WITH_SEEKER`, `RETROACTIVE`, `EXTENDED_RESPONSE`), KBP response parsing,
bonding fallback, account-key write, key flooding, and device quirks for Sony,
JBL, Nothing and Google model IDs. `BluetoothAudioManager.java` handles HFP
connection, SCO audio, live passthrough and M4A recording. `WpairLog.java` tees
to a log file and `LogStore`; `WpairTerminal.java` tails it; `WpairRecordingsFragment.java`
plays/shares recordings. `FastPairDevice.KnownDevices` is a static table of 18
model IDs with vendor and known-vulnerable flags.

**Limits and bugs.** No GATT explorer: only the Fast Pair service and three
characteristics are ever touched. No advertisement history beyond the current
adapter list. No export of devices, GATT trees or evidence. Recordings are
stored app-private but unencrypted; there is a single disclaimer, not per-action
consent. `floodAccountKeys` runs 10 writes from the UI with no rate limit.
Address handling assumes the BLE address is stable; Android often exposes a
random address, and the BR/EDR address is only obtained from the KBP response.
The model table is hardcoded and has no update path or source links. Android
GATT APIs are used with private-API reflection (`tryCreateBondWithTransport`),
which has no BlueZ equivalent.

**Android coupling.** `BluetoothGatt`, `BluetoothLeScanner`, broadcasts,
`BluetoothHeadset`/`A2dp`, `AudioRecord`/`AudioTrack`/`MediaCodec`, `Intent`.

**Port.** Keep, with explicit lab mode. `btleplug` for scan/GATT, `zbus`/BlueZ
for adapter, bonding and Fast Pair specifics; keep verification as default,
account-key writes and HFP capture behind a second named-device consent; add
advertisement history, a GATT explorer, a model-ID database with provenance,
JSON/CSV export and `btmon` HCI capture as evidence. The Rust design is already
started in `research/whisperpair.md`; this inventory adds the missing
advertisement/GATT/model-db scope.

### 1.6 Local network

**Implemented.** `localnetwork/LocalMain.java` scans the current subnet or a
manual target and keeps the last result. `localnetwork/utils/AdvancedLocalScanner.java` does
root discovery with `nmap <cidr> -sn -PE -n -PP -T4 --stats-every 1s`, then
`arp-scan -l`, `ip neigh`, and per-host `nmap -O` (or `-F` fast mode); it also
auto port-scans devices when `autoScan` is on (`--script=banner` when
`autoBanner` is on). `localnetwork/nonroot/NonRootScanner.java` is the rootless
path: 40 s discovery + 40 s enrichment budgets, ICMP, ARP, mDNS, SSDP, NetBIOS,
SNMP (`public`), Google Cast, rDNS, TCP connect scan of `ScanConfig.SCAN_PORTS`
(617 ports), banners, and `DeviceClassifier` with evidence ranks (self,
SNMP, UPnP, Cast, Bonjour, gateway, NetBIOS, ports, vendor, TTL). The device
dialog (`LocalAdapter.newDialog`) offers vulnerability checks (EternalBlue,
SMBGhost, BlueKeep, CVE-2022-27255 via Arsenal entries), MSF, Hydra, Wake-on-LAN,
payload generation, a custom Arsenal exploit, a per-host `nmap -A --script=vuln`
report (`NmapReportGenerator`), Cameradar, and NetCut (ARP-based connection
cut/restore, including "cut all"). The port viewer shows per-port service,
banner and raw nmap output.

**Limits and bugs.**

- `CheckEternalBlue`, `CheckSmbGhost`, `CheckBlueKeep`, `ScanLocalNetwork` and
  `ScanLocalDevice` are dead code (no callers in the tree). The live LAN path is
  `AdvancedLocalScanner` + `NonRootScanner`; the live vulnerability path is the
  Arsenal entries seeded by `Core.getExploits()`, which has the stale-list side
  effect described in §0.
- `LocalAdapter` sets the CVE-2022-27255 port to `23` (`setPort("23")`), while
  the script sends SIP to that port and then checks whether telnet is still
  open; the semantics are unusual and undocumented in the UI.
- `NmapReportGenerator` runs `nmap -A --script=vuln -Pn` on every "report"
  tap. That is intrusive and can trip IDS or crash fragile devices; it is not a
  "report" action.
- NetCut (`localnetwork/utils/CutNetwork.java`, `megacut.py`) is a denial-of-service tool
  with no scope or consent, and only a fixed 20 s option for the temporary cut.
  It conflicts with the port's non-destructive posture.
- The live root discovery (`AdvancedLocalScanner`) uses `-sn`; the dead
  `ScanLocalNetwork` still carries the deprecated `-sP`.
- Device identity is mostly IP + MAC; no IPv6, no asset persistence beyond the
  last scan, no timeline, no credentials, no finding linkage.
- Rootless path caps discovery to `MAX_HOSTS = 8192` but the UI never explains
  what was skipped; SNMP community is fixed to `public`.

**Android coupling.** `WifiManager`/`DhcpInfo` for gateway/subnet, `Build` for
self-classification, `Activity`, `AsyncTask`, jCIFS (`NbtAddress`), raw sockets.

**Port.** Keep with changes. Port `NonRootScanner` and `DeviceClassifier` almost
directly (Rust + `/proc/net/arp`, sockets, mDNS/SSDP/SNMP); keep Wake-on-LAN;
replace root nmap calls with the tool runner and XML parsing. Drop NetCut and
the intrusive `--script=vuln` report; move vulnerability checks into the CVE
pack. Add SMB/RDP/LDAP enumeration, ONVIF/RTSP discovery, IPv6 neighbour
discovery, and a persistent asset model.

### 1.7 Nmap

**Implemented.** `nmap/NmapScanner.java` has a target field, five profiles
(default, fast, full, intense, custom), chips for `-O`, `-sV`, `-F --top-ports 100`,
`-Pn`, `-sC`, `-A -T4`, `-sU`, `-v`, live output, metrics (lines/ports/hosts/time),
cancel, 12-entry target history, copy/save/share/clear, fullscreen view, and
persists the last output and metrics in preferences. `nmap/utils/ScanTarget.java`
runs through `su`/chroot or guest stream, and explicitly blocks raw/L2 flags in
rootless mode (`needsRawOrL2`).

**Limits and bugs.** Output is treated as text; no XML parsing, no per-host
model, no NSE script catalog (only `-sC`), no multiple named targets, no
scheduling, no diff. Custom flags are unvalidated and appended to a shell
string. History is 12 strings in one preference. Save is `.txt` only.

**Android coupling.** `AsyncTask`, `Activity`, `FileProvider`, share intents.

**Port.** Keep with changes. MVP keeps profiles/live output/cancel. Core adds
`-oX -` XML parsing into hosts/ports/scripts, an NSE browser with safe defaults
and descriptions, multi-target runs, job records, and XML/JSON export as
evidence. The runner must be argv-only; custom flags become a validated argv
list, not a string.

### 1.8 Nuclei (Web scanner)

**Implemented.** `nuclei/NucleiMain.java` is a target list with status and
severity filters; `NucleiScanService.java` is a foreground service that runs one
site per scan with `-jsonl -stats -silent -no-color -duc -timeout 8 -retries 1
-severity <floor>`, parses JSONL, tracks progress from `"percent"`, tees a log
file, posts notifications, and supports cancel. `NucleiReport.java` lists
findings, filters by severity and search, and shows extracted results, tags and
CVE. `FindingsAdapter.java` renders severity, description, evidence, tags, CVE.
`NucleiTerminal.java` tails the per-site log. `InstallNuclei.java` +
`install/InstallService.java` download the latest release and fetch templates
with `nuclei -ut`, using a marker file.

**Limits and bugs.**

- One URL per site; no target import, no tags/template selection, no headers,
  cookies, proxy, rate limit or concurrency control.
- `custom/NucleiItem.java` keeps title/description/authors/tags/references/
  severity/results/cve/host/ip. It drops `template-id`, `matcher-name`,
  `curl-command`, `request`/`response` and timestamps. Without `template-id`
  there is no stable finding identity, so retest/diff and report dedupe are
  impossible.
- `NucleiItem.parseItem` assumes `author`/`authors` and `references` are JSON
  arrays; a scalar value throws and the surrounding catch aborts the rest of the
  item, silently losing tags, references or CVE.
- `Site.addNuclei` drops any finding whose description is shorter than two
  characters (`custom/Site.java:114`); some real templates have no description.
- Site identity is a list position: `Core.addSite` returns
  `ss.indexOf(site.getJSON())` and `deleteSiteByPosition` removes by index.
  Duplicate URLs collide and removing a site shifts every later index used by
  running scans/notifications.
- Rescan resets `vulnsCount` to `new int[]{0, 0, 0, 0}` (four entries) while the
  model has five severities (`NucleiMain.onRescan`).
- The sites list is a JSON array inside encrypted preferences; findings grow
  without bound and there is no per-run history.
- Template installation is "latest" plus `-ut`, unpinned, with no checksum and
  no provenance.
- The scan can target any URL; there is no scope check.

**Android coupling.** Foreground service, wake lock, notifications, broadcasts,
`SharedPreferences`, external files.

**Port.** Keep with changes. Reuse the target list/severity/console/report UX.
Rebuild the data model: one run per target and template set, stable UUIDs,
SQLite findings, preserve `template-id`, `matcher-name`, request/response and
`curl-command`, store template provenance and hashes, support target lists and
headers from the vault, and enforce scope. Add a template manager (card 7 in
§3.2).

### 1.9 Arsenal (custom exploits and SearchSploit)

**Implemented.** `arsenal/ArsenalFragment.java` hosts two tabs: Hub and DB.
`ArsenalHubTab.java` lists user exploits, adds via `AddExploitSheet.java`, runs
via `RunExploitSheet.java` with `{VAR}` inputs and a success pattern.
`arsenal/ArsenalDatabaseTab.java` searches `searchsploit <q> --json`, installs
ExploitDB by `git clone --depth 1 https://gitlab.com/exploit-database/exploitdb`,
shows a detail sheet, copies a script into `/sdcard/Stryker/exploits`, and opens
the source in `searchsploit/ExploitWebview.java` (local file or exploit-db.com).
`custom/Exploit.java` builds `python3 /exploits/<path> <args>` or
`./exploits/<path>` and substitutes `{IP}`, `{PORT}`, `{MAC}`, `{GW}`, `{MASK}`.
`exploithub/utils/BasicExploitLaunch.java` runs it and matches a success
pattern.

**Limits and bugs.** Shell strings throughout. No risk labels, no scope, no
confirmation, no argv validation. The success pattern is a substring check; an
empty pattern always matches (§0). `Core.getExploits()` seeds four built-ins as
a side effect and returns the stale list on first call; built-ins use paths
(`eternalscan.py`, `ghostscanner.py`, `bluekeepscan.py`) while the dead check
classes use different names (`ghsotscanner.py`). Scripts are stored in
preferences as JSON, with no export and no checksum. ExploitDB is cloned from
GitLab at `HEAD`, unpinned. `ExploitDbInstaller` is progress-heavy but has no
resume.

**Android coupling.** SAF file picker, WebView, share intents, preferences.

**Port.** Keep the Hub/DB idea, drop the shell. Arsenal becomes signed JSON
content: `name`, `description`, `argv`, `variables`, `requires`,
`risk`, `references`, `destructive: false`, `success` matcher, `evidence`.
The DB stays read-only (search, view); "add to Arsenal" copies a reviewed script
into the project and creates a draft entry. No automatic execution of an
ExploitDB file. This is also the natural place for CVE pack references.

### 1.10 Metasploit

**Implemented.** `metasploit/Metasploit.java` browses modules with search and
filters; `metasploit/utils/MetasploitUtils.java` boots two `msfconsole` sessions (console
and shell) via `metasploit/utils/MsfRpcConsole.java` (despite the name, it is an
interactive `msfconsole` session over chroot/SSH, not RPC), parses `show exploits` and `show
auxiliary` by fixed columns, then `getArguments` parses `show options` by
splitting on 2+ spaces and uppercase names. `SetValues.java` + `ValueAdapter.java`
render arguments, prefill `RHOSTS`/`RHOST` from the target, `LHOST` from
`Core.getLocalIpaddress()`, and `RPORT`/`LPORT`/`THREADS` as numeric with port
suggestions. `ExploitLaucnher.java` runs `use`, `set ...`, `run -j`; has
`exploit`, `check`, jobs kill, console persistence, fullscreen/copy/save/share.
`PayloadGenerator.java` runs `msfpc <type> <ip> <port>` for 14 payload types and
parses `created:`. `InstallMetasploit.java` + `InstallService` install via snap,
Rapid7 omnibus or a git clone.

**Limits and bugs.**

- `sessionsCount` is hardcoded to `"0"` (`Metasploit.reloadModules` line 289);
  there is no session list, interaction or meterpreter.
- Opening a module immediately runs it: `onViewCreated` starts `launchExploit()`,
  which ends in `run -j` (`ExploitLaucnher.java:127, 242`). `check` exists but
  is not the default.
- Module parsing is fixed-column and language/format sensitive; module lists
  are re-fetched by running console commands, not from a database.
- No workspace/database per project, no module metadata cache, no output
  parsing into findings, no target/scope validation.
- `LHOST` prefill is the WiFi IP from `Core.getLocalIpaddress()`
  (`ValueAdapter`), not the interface facing the target or a user choice, so
  payloads can bind the wrong address on Ethernet/VPN/multi-homed hosts.
- The console boots two sessions (console and shell) and has 90 s idle/20 min
  boot caps; it restarts on failure, which can be slow but is visible.
- `DefangedMode`/`ForceExploit` are injected as arguments by `MsfExploit`
  (`setArguments`); `ForceExploit` defaults to `false`, `DefangedMode` to
  `true`, and the UI does not explain either.

**Android coupling.** `su`/chroot or guest SSH, `Activity`, notifications,
Clipboard, FileProvider.

**Port.** Keep with changes. Keep the module browser, argument wizard and
`check`; make `check` the default and require an explicit "run" with scope and
confirmation. In the default profile, expose `check`, auxiliary/scanner modules
and payload generation; module execution (`exploit`/`run`) is a lab-mode action,
not part of the default build. Add a sessions view (`sessions -l`, then interact
through the console) in lab mode, a per-project workspace (MSF DB is optional and
can be heavy; start with per-project target metadata), `msfvenom` payload
generation, and structured output capture. Replace the fixed-column parser with
a documented parser plus fixtures. The port must not auto-run anything on module
open.

### 1.11 GeoMac

**Implemented.** `geomac/GeoMac.java` renders an osmdroid map of pins with
categories LOOKUP, SCAN, CRACKED_HANDSHAKE, CRACKED_PIXIE, MANUAL, filters,
search, "cracked only", add-pin from pasted coordinates, pin dialog with
copy/open/delete, KML/JSON export, JSON import/merge, and clear.
`geomac/GeoLookup.java` tries Apple WLoc (`gs-loc.apple.com/clls/wloc`) then
`api.mylnikov.org`; `AppleWloc.java` implements the protobuf-ish request.
`GeoStore.java` keeps pins in one preference key (`geomac_pins_v2`), with
legacy migration. `GeoHooks.java` records scans (if `geomac_bg_scan`),
handshakes and Pixie results. `GeoExporter.java` writes KML and JSON.
`GeoMacInline.java` is a `PROCESS_TEXT` share target for MAC/coordinate text.

**Limits and bugs.** No CSV export, despite the README's "WiGLE-style KML/CSV".
No track/wardriving path, no GPS source (it geolocates BSSIDs, not the device),
no capture upload, no timestamp filter beyond the pin dialog. Pins are stored in
preferences with no cap. Lookups send BSSIDs to Apple and Mylnikov with no
consent or provider choice; the Apple endpoint is undocumented and can change.

**Android coupling.** osmdroid, `PROCESS_TEXT`, `Activity`, OkHttp.

**Port.** Keep with changes. Use Leaflet/MapLibre with OSM tiles and a local
cache; keep Apple/Mylnikov as optional providers with explicit consent and a
provider abstraction; add CSV/GeoJSON export, session tracks, timestamp filters,
and a "project pins" model. Do not make geolocation a default background
behavior.

### 1.12 Core manager and toolchain

**Implemented.** `coremanger/CoreManager.java` lists installed apt packages
(`Apt.listInstalled`), pip packages, searches/installs pip directly, filters
installed, and has tool rows for Metasploit, Nuclei, Hydra and SearchSploit with
install/uninstall and progress. `engine/Apt.java` builds apt/dpkg commands.
`Core.isToolInstalled` checks a preference flag, known paths or `command -v`;
`uninstallTool` removes paths and preferences. Actual mount/unmount/delete of
the chroot lives in `settings/SettingsHomeFragment.java` and
`appintro/install/InstallService.java`, not here.

**Limits and bugs.** No version pinning, no integrity metadata, no dependency
graph, no disk usage, no repair of a partially installed tool, no update check.
Uninstall is best-effort path deletion plus `apt remove`. The manager is named
"Core manager" but is a package manager; the README's "mount/unmount/repair"
claim does not match this class.

**Android coupling.** chroot/apt, `su`, broadcasts, notifications.

**Port.** Change completely. Replace with a toolchain manifest (`tools.json`)
and a Doctor: detection, version, install method (pacman/static/AUR/pipx),
sha256, capabilities, required-by, last check. Package installation belongs to
the OS package manager; the app should show the exact command and verify the
result, not run arbitrary install scripts.

### 1.13 Terminal

**Implemented.** `terminal/` is a NeoTerm fork: a full VT emulator
(`backend/TerminalEmulator.java`, 1,980 lines), `TerminalView`, tabs, session
profiles, extra keys, colors/fonts, `NeoTermService` (foreground), and
`NeoTermActivity.kt`. The Stryker session runs `assets/bin/stryker-ch` (chroot)
or `ssh:guest` for rootless; other sessions run Android bash or `android-su`.
`NeoTermBridge/` provides `StrykerLog`; `NeoLang/` is a small scripting language;
`Xorg/` provides X sessions and `chrome-tabs/` the tab UI.

**Limits and bugs.** 17,601 lines to maintain an Android terminal; the UI is
phone-first; session state and notifications are Android services. On a desktop
the OS terminal and `xterm.js` already solve this.

**Android coupling.** Everything: PTY via Android, services, intents, Xorg.

**Port.** Drop the emulator. Use `xterm.js` + a Rust PTY (`portable-pty`), tabs,
profiles, copy/paste, resize, explicit root-shell path through the helper, and a
"open terminal in project directory" action. Keep the idea of named session
profiles; do not port NeoLang/Xorg/chrome-tabs.

### 1.14 Wordlists

**Implemented.** `wordlists/WordlistsFragment.java` lists local lists with
category filters, line counts, preview, rename, category, normalize, mutate,
duplicate, share, delete. `WordlistStore.java` keeps a `.stryker-index.json`
with category/origin/note/line count and atomic-ish file operations.
`WordlistCatalog.java` has SecLists downloads; `WordlistDownloader.java`
requires HTTPS, supports gzip, stages `.part` files. `WordlistGenerator.java`
has eight presets (top 10/250, PINs, WiFi defaults, usernames, keyboard walks)
and CHARSET/MASK/NUMERIC/MUTATE modes with a 5M line default limit.
`WordlistNormalizer.java` dedupes/sorts/filters (WPA-only, length, ASCII,
lowercase) in 200k-line chunks. `WordlistPickerDialog.java` is reused by
handshakes, Hydra, hashcrack and WPS.

**Limits and bugs.** No checksums and no pinned SecLists revision; downloads
follow `master`. No rule files, no compression on disk, no resumable downloads,
no disk quota. The index is a JSON sidecar that can drift from the files.
`HydraEngine` does not quote wordlist paths (`-L ` + path), so a list with spaces
breaks Hydra even though the handshake cracker quotes paths.

**Android coupling.** SAF import, share intents, preferences for last pick.

**Port.** Keep the whole model. Pin content to a release with sha256, support
resume, add hashcat `.rule` files and mask generation, and reference wordlists
by ID in jobs so moving a list does not break history.

### 1.15 Hashcrack

**Implemented.** `hashcrack/HashCrackDialog.java` (reachable only from the
Wordlists screen's hash card) accepts multiple hashes, detects type by length,
supports MD5, SHA-1, SHA-224/256/384/512, NTLM, MySQL 4.1+ and MD5(MD5), salt
prefix/suffix, a wordlist picker, progress and results. `HashCracker.java` runs
batched CPU workers (2,048 candidates per batch, queue depth 8) and reports
hashes/second; `HashType.java` uses BouncyCastle MD4 for NTLM.

**Limits and bugs.** CPU only; no bcrypt, scrypt, Argon2, PBKDF2 or Kerberos;
no rules/masks; no GPU; no session restore; results are not persisted; the
dialog is buried in Wordlists. Upstream also has hashcat available in the chroot
but does not use it.

**Android coupling.** BouncyCastle, dialog, wordlists.

**Port.** Change. Use `hashcat` as the engine (GPU, rules, masks, 22000, NTLM,
bcrypt/argon2) with `--status-json`/`--status` parsing, session restore and a
result store. Keep a small fast native fallback only for fixtures and for
environments without hashcat. Surface it from Handshakes and from a top-level
Hashcrack page.

### 1.16 SearchSploit

**Implemented.** There is no standalone screen. It is the DB tab of Arsenal
(`arsenal/ArsenalDatabaseTab.java`) plus `searchsploit/ExploitWebview.java` for
reading the source. Search runs `searchsploit <q> --json`, parses one JSON
object per line, shows title/date/author/type/platform/path/EDB-ID, and can copy
a script into the hub. It installs ExploitDB itself with a shallow GitLab clone.

**Limits.** Search is a single string; no CVE/EDB-ID filter, no local mirror
version, no update diff, no offline index besides the clone, no export/import.

**Android coupling.** WebView, SAF/share intents, shell access to the chroot.

**Port.** Keep as a read-only browser backed by a packaged ExploitDB snapshot
(or the distro package); add filters by CVE/EDB-ID/platform/type and a
"reference in report" action. Do not execute DB scripts directly.

### 1.17 Hydra

**Implemented.** `hydra/HydraDialog.java` supports 28 services with default
ports, wordlist or single login/password, thread slider defaults to 16, verbose,
stop-on-first, progress, credential parsing, copy and a terminal view.
`HydraEngine.java` builds `hydra -t ... -V -F -l/-L ... -p/-P ... service://host:port`,
writes a transcript under `Stryker/hydra/`, and parses found credentials and
progress. Reachable only from a device dialog in Local network.

**Limits and bugs.** Wordlist paths are not quoted in the command
(`HydraEngine.buildCommand`), so paths with spaces break. Port and target are
concatenated into a shell string. No lockout detection, pacing/backoff, resume,
IPv6 bracket handling, per-service extra options, or vault integration.
Credentials live in memory and in a plaintext transcript; logs can capture the
command line.

**Android coupling.** Dialog, `AdvancedProcess`, wordlists, share.

**Port.** Keep with changes. Make it a job with structured args, quote paths,
integrate the vault, add conservative pacing and lockout warnings, store the
transcript as evidence with a hash, and redact secrets in logs. Provide it as a
top-level module and from host detail.

### 1.18 Cameradar

**Implemented.** `cameradar/CameradarInstall.java` installs the latest Cameradar
release from GitHub (`install/InstallService.cameradarCommands`), and
`localnetwork/LocalAdapter.radarDialog` runs
`cameradar --custom-credentials /CORE/Cameradar/credentials.json --custom-routes
/CORE/Cameradar/routes --ui plain --targets <ip>`, parsing "Username:" and
"Password:".

**Limits and bugs.** One IP at a time, only from a device dialog. No ONVIF,
no RTSP metadata, no snapshot, no camera inventory, no export. Credentials and
routes are hardcoded payload paths, not content. Install is unpinned.

**Android coupling.** Dialog, install service, chroot.

**Port.** Keep with changes, lower priority. Pin the binary (sha256), pass an
argv array, and add a Camera discovery module: ONVIF WS-Discovery, RTSP OPTIONS,
HTTP fingerprints, subnet sweep, snapshot (ffmpeg) with explicit consent, and
credential testing only on scoped targets. Store results as assets with
evidence.

### 1.19 Settings

**Implemented.** `settings/SettingsHomeFragment.java` has toggles for saving
APs, hiding MACs, auto scan/port scan, auto WiFi, promo mute, banner detection,
Pixie interface down, internal deauth, GeoMac background scan/satellite, MSF
autostart, max parallel scans, interface assignment, custom per-USB monitor
commands, logs, VM settings, chroot unmount/delete (including
`pm uninstall com.zalexdev.stryker`). `SettingsChangeInterfaces.java` assigns
scan/HS/deauth/WPS interfaces. `commands/CustomCommandsWifi.java` edits
enable/disable monitor commands keyed by USB PID.

**Limits and bugs.** Preferences are the schema; everything is global and
untyped. "Hide" only affects display; logs always mask MACs. "Max parallel"
only feeds the non-root LAN scanner. The custom command editor lets the user
store arbitrary shell strings for monitor mode, which is a privilege footgun.
"Delete" uninstalls the app.

**Android coupling.** `SharedPreferences`, `Build`, `ConnectivityManager`,
`su`, `pm`.

**Port.** Change. Settings should be typed and scoped: project defaults, attack
adapter and role, scope/authorization, redaction policy, vault backend, storage
paths, toolchain, notifications, language. No arbitrary shell command editor;
per-adapter quirks become declarative data with a "test this adapter" action.

### 1.20 Logs

**Implemented.** `logger/LogStore.java` is a WAL SQLite log database (200k row
cap, 4k trim, 20k queue, batch writes), with level/tool/message; mac masking on
every insert. `LogTool.java` classifies commands into tools (wifi, aircrack,
wps, nmap, nuclei, hydra, metasploit, camera, apt, iface, android, etc.).
`LoggerFragment.java` has paged search, level and tool chips, live tail, clear,
save and share (`.log` via `Exports`).

**Limits and bugs.** Always masks MACs (even with `hide` off), masks nothing
else: PSKs from `connectWiFi2` calls, Hydra `-p` values, MSF args and
OnlineHashCrack emails can land in logs. No job/run correlation, no per-project
log, no structured fields, no audit stream, no retention policy. The log is a
single global database.

**Android coupling.** SQLite, broadcasts, FileProvider, share.

**Port.** Keep the UX, change the model: JSONL structured logs with `job_id`,
`project_id`, `tool`, `event`, `level`, `redactions`; separate append-only audit
log for destructive actions; policy-driven redaction (MAC/BSSID/secret/token)
driven by project settings; export and retention. Upstream's always-mask is a
bug to fix, not a feature to copy.

### 1.21 App intro, OTA, account

**Implemented.** `appintro/AppIntroActivity.java` has nine pages (welcome,
consent, capabilities, engine select, permissions, phone check, chroot install,
QEMU install, final), with `DeviceCapabilities` checks (arch, root, memory,
storage, network, UML, QEMU), `InstallService` (foreground install + logs) and
`Slide3`/`SlideQemuInstall`. `ota/UpdateManager.java` fetches
`stryker_manifest.json` from GitHub raw, verifies the APK sha256, downloads and
installs; `NotificationPoller` posts news/update notifications;
`UpdateScheduler` uses WorkManager every 12 h; `ManifestService` caches.
`account/Account.java` shows username, device info, GitHub and licenses.

**Limits and bugs.** Android-specific install/permission flows; the manifest
also carries chroot/QEMU payloads the port does not need. App self-update via
APK is replaced by the package manager. Account has no authentication and no
server; it is a profile screen.

**Android coupling.** Activities, intents, permissions, WorkManager,
foreground services, PackageInstaller/APK install, GitHub raw + release
downloads.

**Port.** Drop intro/OTA/account as product surfaces. Replace with a first-run
setup (toolchain doctor, adapter selection, scope defaults, import prompt) and
signed *content* updates (CVE pack, templates, Arsenal) with sha256 and
rollback, reusing the `VerifiedDownloader` idea. Keep About/licenses and
upstream attribution.

### 1.22 VNC, HID, USB Arsenal (out of scope)

- `vnc/` (1,061 lines): `VNCFragment.java`, `VNCService.java`, install stages,
  plus `assets/install_xfce.sh`, `uninstall_xfce.sh`, `systemctl-shim`.
  The host already has a desktop; a second XFCE session adds dependencies and
  attack surface. ADR-006. **Drop.**
- `hid/` and `usbarsenal/` (5,798 lines): DuckyScript parser, keymaps, HID
  report stream, configfs gadget profiles, mass storage, RNDIS/ECM/ACM,
  `ScreenViewerActivity`, `usb-attach.sh`. `/sys/class/udc` is absent on the
  target laptop, so the device cannot present as a gadget. **Drop.**
- Android `UsbManager`/`UsbHostAccess`/`UmlUsb` adapter detection and guest USB
  passthrough: replaced by `sysfs`/`netlink` on Linux. **Drop.**
- `Xorg/`, `chrome-tabs/`, `NeoLang/`: terminal/X plumbing, not a desktop app
  requirement. **Drop.**

**Android coupling.** USB gadget/configfs, ACM backchannel/ScreenViewer, Xorg,
Android services and intents. All of it is dropped with the modules.

---

## 2. Cross-cutting gaps

These are not module details; they are capabilities the app never had, and
each one blocks a class of expansion.

### 2.1 Reporting and export

Upstream exports are ad hoc: nmap plain text
(`Logger.generateNmapReport`, `Stryker/reports/<ip>_<date>.txt`), nmap text in
`Stryker/nmap`, MSF console text in `Stryker/msf`, Nuclei as a share-sheet
string (`NucleiMain.shareReport`), GeoMac KML/JSON, and logs as `.log`.
There is no report object, no evidence references, no tool versions, no scope,
no authorization record, no hash, no template and no redaction beyond MACs.
The 6.5.1 changelog's "diagnostics export" is a support ZIP
(`engine/Diagnostics.collect`), not a client deliverable.

**Needed:** a report model (JSON) and a renderer (Markdown/HTML), evidence
references with SHA-256, tool versions, a timeline, redaction policy, and
templates. Reports must be reproducible from stored data, not re-run.

### 2.2 Scan history and runs

There is exactly one LAN scan (`last_network_scan`), one Nmap output and 12
Nmap target strings, one GeoMac pin list, and per-target Nuclei JSON that is
overwritten on rescan. There are no run records, no timestamps per observation,
and no way to compare two scans. `NucleiItem` loses `template-id`, so even if a
run existed, findings could not be matched.

**Needed:** `runs` (project, kind, tool, versions, config hash, start/end,
status) and `observations` (run, asset key, finding key, value, evidence id).
Every module writes through the run model.

### 2.3 Scheduling

The only scheduler is OTA (WorkManager, 12 h). There is no scheduled scan,
retest, capture window, report generation, or cleanup. A desktop app that is not
always running should not pretend to be a daemon; scheduling belongs in a CLI +
systemd user timer, with the GUI showing and editing the schedule.

### 2.4 Project and workspace model

All state is global: one encrypted preferences file, one log DB, one captured
folder. Saved networks, sites, exploits, pins and last scans are not scoped to
an engagement. On a shared laptop, two clients' evidence mixes. There is no
place for scope, authorization, notes, contacts, timeline, report snapshots or
data retention.

**Needed:** `Project` with scope (CIDRs, hosts, SSIDs/BSSIDs, domains, BLE
address patterns), exclusions, authorization reference, dates, tags, members,
retention; per-project directories; every entity carries `project_id`.
Deleting a project must delete only its artifacts, and export must be a
self-contained bundle.

### 2.5 Credential vault

PSKs are in `EncryptedSharedPreferences` (`Core.saveNetwork`), but the `Core`
constructor falls back to `PreferenceManager.getDefaultSharedPreferences` if
the keystore fails (`utils/Core.java:128–158`), so a broken keystore silently
downgrades to plaintext. Saved networks export as plaintext CSV. Hydra writes
plaintext transcripts. Logs can contain secrets. WhisperPair recordings are
unencrypted. There is no access control, no audit, no source tracking
(captured/cracked/manual), no reuse detection and no expiration.

**Needed:** OS keyring (Secret Service) per project, typed secrets, reveal with
confirmation, auto-clear clipboard, redaction in logs/reports, audit of reveals,
and an explicit "include secrets" export mode.

### 2.6 Attack graph

Data exists but is disconnected: `custom/Device.java` has IP/MAC/vendor/OS/ports;
`AttackMonitor` has clients only while an attack runs; `Wi-Fi` has BSSIDs;
handshakes have BSSIDs in filenames; Nuclei has URLs; BLE has addresses;
GeoMac has coordinates. There is no edge model (AP → client, host → service,
service → finding, finding → credential, credential → host), no persistence and
no visualization.

**Needed:** asset/edge tables keyed by normalized identifiers, a graph view, and
graph-aware reports ("this credential also works on 10.0.0.12"). Start with the
model in Core; visualize later.

### 2.7 Notifications and job model

Each feature invents its own notification/foreground service: `InstallService`,
`NucleiScanService`, MSF notifications, `BruteHandshake`, `VNCService`,
`NmapReportGenerator`. There is no shared `Job` (queued/running/succeeded/
failed/cancelled), no cancellation by job id, no restart recovery, no "what is
running now" screen. The dashboard cannot show activity.

**Needed:** one job table and event stream; notifications derived from it; a job
center page; restart recovery marks interrupted jobs and offers resume where it
is safe.

### 2.8 CLI / agent mode

None. Every action is a Fragment. There is no JSON output, no headless mode, no
exit-code contract, no API. This blocks automation, CI fixtures, scheduled
retests, remote sensors and agent use. The port's Rust core should expose a
library and a CLI (`stryker ... --json`) as first-class consumers, with the
Tauri app as one client.

### 2.9 Plugin / extension model

The closest thing is the Arsenal "custom exploit" (a file path, args and a
success pattern), plus optional Nuclei templates. There is no manifest, no
version, no signature, no capability declaration, no sandbox, no provenance.
Downloads are "latest" from GitHub/SecLists/GitLab with no checksums.

**Needed:** content packs (CVE checks, Nuclei templates, Arsenal entries,
report templates, wordlist metadata) with a schema, sha256, source URL,
signature (optional minisign), compatibility range and a dry-run/validate step.
Code execution stays in a pinned Python venv or in Rust; no arbitrary shell.

### 2.10 Remote sensors

None. The Android app itself is effectively a portable sensor, but it has no
export/stream protocol beyond files. For a laptop, a remote sensor is the only
way to cover a site you are not physically at (or a different floor).

**Needed (later):** `stryker-sensor` daemon with mTLS enrollment, a narrow job
protocol (scan/capture/BLE), artifact upload, heartbeat, scope enforcement and
version reporting. Start with signed capture import, then the daemon.

### 2.11 Collaboration and API

None. The app is single-user and file-based. Collaboration (shared server,
comments, roles) is a different product with a large security surface; drop it
for now. A local API is mostly a worse CLI; prefer JSON CLI + MCP over a
network listener. Shared project bundles and diffable JSON reports cover most
"collaboration" needs without a server.

### 2.12 Import from Android

The Android app can export:

- `Stryker/captured/*.cap|pcap` (names `HS_*`, `PMKID_*`, `MassHS_*`).
- `Stryker/saved_networks.csv` (SSID, Password, WPS Pin, BSSID).
- `Stryker/geomac/export-*.json` and `.kml`.
- `Stryker/wordlists/*`, `Stryker/exploits/*`, `Stryker/nmap/*.txt`,
  `Stryker/msf/*.txt`, `Stryker/hydra/*.log`.
- Nuclei logs (`nuclei-logs/nuclei-<id>.log`) start with a
  `nuclei scan: <target>` header and contain one `[OUT]` JSON line per finding;
  best-effort import can recover target and findings.

It cannot export: encrypted preferences, Nuclei findings as JSON, Arsenal
metadata, Nmap history, or the last LAN scan. Do not attempt to decrypt
Android's EncryptedSharedPreferences off-device; the Keystore key is not
exportable. Build an `import android <dir>` command that creates a project,
imports captures and verifies them, imports the CSV into the vault with a
warning, imports GeoMac JSON, and attaches logs as evidence.

### 2.13 Safety, scope and authorization

Only WhisperPair has a disclaimer (`wpair_disclaimer_*` + `disclaimer_ack`).
Deauth, WPS, PSK brute, NetCut, MSF run, Hydra, Cameradar and Nuclei have no
scope check, no ownership confirmation, no rate limits and no audit. MSF
auto-runs. Arsenal's empty pattern always succeeds. Downloads are unpinned.

**Needed:** a scope object (project) enforced in the runner, per-action consent
for disruptive tests, a kill switch, bounded deauth (count/duration, no
broadcast by default), no kills of host services, an append-only audit log, and
a "lab mode" that is off by default.

### 2.14 Evidence integrity

There is no hashing, no immutable artifact store, no collector identity, no
command provenance beyond logs, and captures can be renamed/deleted from the UI.
For a report, "we captured this handshake at this time on this adapter with this
tool version" is not reconstructible.

**Needed:** content-addressed evidence (SHA-256), metadata (tool, version, argv,
target, timestamps, adapter), append-only evidence table, and a bundle export
that verifies hashes.

### 2.15 Testing and quality

No unit/integration tests; CI only compiles. Parsers (`ScanWifi`, `CaptureInfo`,
`NucleiItem`, `MsfExploit`, `HydraEngine`, `DeviceClassifier`) have no fixtures.
Command construction is string-based and untested. This is the largest quality
gap and the reason the port must start with fake tools and fixtures.

---

## 3. Expansion portfolio

Scoring: **Value** High/Med/Low. **Effort** S ≤ 3 focused days, M 4–10, L 11–25,
XL > 25. **Risk** is legal/technical/security; high means destructive, privacy-
sensitive or privilege-heavy. **Phase**: MVP = first usable loop (M0–M2), Core =
complete pentest suite (M3–M5), Later = post-1.0 enhancements (M5+), or Drop.

### 3.1 Ranked table

| # | Idea | Value | Effort | Depends on | Risk | Phase |
|---|---|---|---|---|---|---|
| 1 | Project/workspace + scope | High | L | storage, job model | Low | MVP (thin), Core (full) |
| 2 | Job model + notifications + job center | High | M | runner, event bus | Low | MVP |
| 3 | Safe-mode/scope guard + audit | High | M | project, runner, helper | Legal high | MVP |
| 4 | Android data import | High | S–M | project, vault, capture parser | Low | MVP |
| 5 | Report/evidence bundle v1 (MD/JSON) | High | M–L | project, evidence, findings | Low | MVP (M2), Core (templates) |
| 6 | Retest/diff | High | M | runs, stable finding keys, reports | Low | Core |
| 7 | Nuclei template manager (pinned, provenance, request/response) | High | M | runner, content store, scope | Medium | MVP (basic run), Core (manager) |
| 8 | Curated CVE pack + runner | High | M per 10 entries | content schema, runner, fixtures | Medium | Core (start M2) |
| 9 | PCAP analysis workspace (handshake/PMKID extraction, hc22000) | High | M | capture parser, hashcat | Low | Core |
| 10 | WiFi 6/6E + WPA3/security inventory | High | M | nl80211/iw, channel model | Low | Core |
| 11 | BLE GATT explorer + advertisement history + Fast Pair DB | High | M | btleplug/BlueZ, export | Medium | Core (M5) |
| 12 | Credential vault | High | M | keyring, project, redaction | High if wrong | Core (before M3) |
| 13 | SMB/RDP/LDAP enumeration | Med–High | M | nmap XML, scope, CVE pack | Medium | Core (M2–M4) |
| 14 | Camera/ONVIF discovery + snapshots | Med–High | M | LAN, RTSP fixture | Medium (privacy) | Core/Later |
| 15 | Attack graph (model first, UI later) | High | L | assets, findings, credentials | Low | Core (model), Later (UI) |
| 16 | Hashcat upgrade (GPU, rules, 22000, sessions) | High | M | runner, wordlists | Low | Core |
| 17 | MSF safety + sessions + workspace | High | M–L | runner, project, scope | High | Core |
| 18 | Rogue AP **detection** (not creation) | Med–High | M | WiFi scan model | Low | Core |
| 19 | CLI / agent mode (`--json`, MCP) | High | L | job/project/content APIs | Medium | Later |
| 20 | Scheduling (CLI + systemd timer) | Med | S–M | CLI, project | Low | Later |
| 21 | Remote sensor | High | XL | CLI, protocol, mTLS, scope | High | Later |
| 22 | Content pack signing + update channel | Med–High | M | content schema, verified download | Medium | Later |
| 23 | Plugin model for checks/templates | Med | L | content packs, sandbox | High | Later |
| 24 | Rogue AP / captive portal **creation** | Low (for this identity) | XL | hostapd, portal, legal review | Very high | Drop / lab only |
| 25 | Collaboration server | Low | XL | multi-user, auth | High | Drop |
| 26 | Local HTTP API | Med | M | CLI | Medium | Later (prefer CLI/MCP) |

### 3.2 Detailed cards

#### 1. Project/workspace + scope (MVP thin)

Problem: all data is global; reports, retest and graph have nowhere to live.

Design: SQLite `projects`, `targets`, `runs`, `observations`, `assets`,
`findings`, `evidence`, `credentials`, `jobs`, `audit`. Project has scope
(CIDR, host, SSID, BSSID, URL/domain, BLE address pattern), exclusions,
authorization reference, dates, tags, retention. Files live under
`~/.local/share/stryker/projects/<uuid>/`. Every command takes `--project`;
the UI has a project switcher and a "scope" badge. Imports create a project.

Proof: two projects can hold the same BSSID/IP without sharing rows; deleting
one leaves the other intact; a job outside scope is rejected before spawn.

Pitfall: do not use list positions as IDs (the upstream Nuclei bug). Use UUIDs.

#### 2. Job model + notifications (MVP)

Problem: several different foreground services/notifications; no "what's running".

Design: one `jobs` table and one event stream. Job fields: id, project, kind,
tool, argv, target, state, progress, started/ended, exit code, log path,
cancel token, parent job, resume token. Runner emits typed events. UI: job
center, per-feature inline console (reuse `AttackMonitor` stages/metrics), OS
notifications on terminal states. Recovery: on start, mark `running` jobs as
`interrupted`; offer resume only for resumable kinds (hashcat, downloads).

Proof: fake long job; cancel kills the process group; app restart shows
interrupted; notification fires once.

#### 3. Safe-mode/scope guard + audit (MVP)

Problem: upstream can deauth everything, run arbitrary Arsenal commands,
auto-run MSF, and cut any host's network via NetCut, with no consent or audit.

Design: scope check in the helper/runner before spawn (target must match
project scope; BSSID/CIDR/URL normalization). Action classes: `observe`
(scan/read), `disrupt` (deauth/WPS/association), `exploit` (MSF run, Hydra),
`capture` (handshake/PCAP), `lab` (account-key write, HFP, rogue AP). `disrupt`
and above require an explicit confirmation naming the target and a reason.
Defaults: targeted deauth with count/duration; broadcast only in lab mode.
Append-only audit JSONL: who/when/project/action/target/argv/result. Kill switch
stops all jobs and restores interfaces.

Proof: a job targeting `10.0.0.0/24` outside scope is rejected; deauth without
confirmation is rejected; audit has one line per action; kill switch leaves
`wlo1` connected.

#### 4. Android import (MVP)

Design: `stryker import android <dir>` and a GUI wizard. Detect the export
tree, create a project, copy captures to evidence (hash, verify with
`CaptureInfo`/aircrack), parse `saved_networks.csv` into the vault (warning:
plaintext source), parse GeoMac JSON, import wordlists with category detection,
attach nmap/msf/hydra logs as evidence. Never try to decrypt preferences.
Show a summary: N captures (M valid, K PMKID), N credentials, N pins, N
wordlists, N log files, skipped items with reasons.

Proof: fixture export tree; duplicate import is idempotent; report redacts
imported passwords.

#### 5. Report/evidence bundle v1 (Core)

Design: JSON is the source of truth; Markdown/HTML renderers. CLI
`stryker report build --project <id> [--template] --out <dir>`.
Sections: cover, scope/authorization, executive summary, methodology, timeline,
assets, findings (severity, CVE, template-id, description, evidence,
reproduction, remediation, references), credentials (redacted by default),
tool versions, appendix, hashes. Each evidence item has id, sha256, size, mime,
source job, command argv, timestamps, collector, redactions. Templates:
`executive`, `wifi`, `internal`, `web`, `ble`; user templates later.

Proof: fixture project renders with all findings; no secret when redaction on;
manifest verifies; link check.

Pitfall: a report generated from live data must be reproducible after the
project changes; snapshot the report input JSON into the bundle.

#### 6. Retest/diff (Core)

Design: stable finding keys per module: Nuclei `(template-id, matched-at, matcher-name)`;
CVE pack `(entry id, target, port)`; nmap `(host, port, proto, service, version)`;
WiFi `(bssid, security, wps_state)`; BLE `(address_type, address, model_id, check)`.
Diff states: `new`, `still`, `fixed`, `regressed`, `changed` (evidence differs).
UI: baseline run vs current run, filters, side-by-side evidence, export delta
report. `stryker retest --baseline <run>`.

Proof: fixture with two runs; exact expected diff; a finding that disappears
is `fixed`, not deleted; an unchanged finding is `still`.

#### 7. Nuclei template manager (Core)

Design: content store with template sets: source repo/commit, sha256, tags,
severity, template-id, author, description, request preview, compatibility.
Actions: import directory/zip, validate (`nuclei -validate`), pin a set, update
with a diff, disable, run selected. Runs preserve `template-id`, `matcher-name`,
`curl-command`, request/response (`-include-rr`), timestamp and target.
Headers/cookies come from the vault; scope check before run; rate/concurrency
limits.

Proof: local fixture server with one matching and one patched template; JSONL
with rr parsed; provenance recorded; a template update shows the diff and does
not silently change results.

#### 8. Curated CVE pack (Core; start in M2)

Design: the schema in `plan/architecture.md` is a good start. Add: `kind`
(`http`, `python`, `rust`, `nmap-nse`), `service`, `port_hint`, `auth_required`,
`cvss`, `affected`, `fixed_in`, `remediation`, `references`, `safe_probe`,
`false_positive`, `evidence`, `fixtures` (vulnerable + patched), `timeout`.
Runner: argv-only, local fixture tests in CI, one JSON result, exit 0 for a
completed check regardless of verdict. Every result becomes an observation;
findings map to CVE ids; reports link to references.

Proof: schema guard; each entry has a vulnerable and patched fixture; no network
in CI; a malformed entry fails the build.

Start with 8–12 entries that fit the app's identity: SMB (MS17-010,
SMBGhost), RDP (BlueKeep), Realtek SIP ALG (CVE-2022-27255), router UPnP
exposure, camera default/anon RTSP, WPS enabled, WPA3 transition mode, BLE Fast
Pair (CVE-2025-36911), TLS/cert issues, default credentials on common services.

#### 9. PCAP analysis workspace (Core)

Design: open `.cap/.pcap/.pcapng`; summary (APs, clients, channels, security,
EAPOL counts, PMKID, deauth, probe requests); per-BSSID extraction; convert to
hc22000 with `hcxpcapngtool`; verify with aircrack/hashcat; export; timeline;
link to handshake library. Port `CaptureInfo` semantics to Rust with fixtures:
classic pcap and pcapng, link 105/127, messages 1–4, PMKID KDE, empty capture,
truncated file. No shell; use a pcap crate.

Proof: fixtures for WPA2 handshake, PMKID-only, pcapng, empty, corrupt; exact
classification; extraction produces a file accepted by hashcat; evidence hash.

#### 10. WiFi 6/6E + WPA3/security inventory (Core)

Design: parse `iw dev <if> scan -u` / nl80211 into a rich model: SSID, BSSID,
band (2.4/5/6), channel, width (20/40/80/160/320), security (open/WEP/WPA/
WPA2-PSK/WPA2-Enterprise/WPA3-SAE/WPA3-Enterprise/OWE/WPA2-WPA3 transition),
AKM suites, PMF (disabled/optional/required), WPS state, 802.11k/v/r, BSS load,
max rate, HE/EHT, RSSI, country/regulatory. UI: band/security/width filters,
"modern network" badges, a channel plan, and an adapter capability report
(`iw phy`): bands, monitor, injection test, 6 GHz. Deauth/WPS are only offered
where they apply; WPA3 SAE is flagged as not crackable by 4-way/PMKID, with a
separate SAE capture path only if `hcxdumptool`/driver support is proven.

Proof: fixtures for a 2.4, 5, 6 GHz scan and each security mode; the 6 GHz
channel map test; an adapter report that refuses 6 GHz when unsupported; no
channel >= 18 heuristic.

#### 11. BLE GATT explorer + advertisement history + Fast Pair DB (Core, M5)

Design: scan history (address/type, name, RSSI timeline, manufacturer data,
service data, appearance, tx power, connectable), GATT tree (services,
characteristics, descriptors, properties, read/write/notify with hex/ASCII,
MTU), Fast Pair decode (model ID, anti-spoofing key, account key filter,
pairing mode), model DB with vendor/source/known-vulnerable, bond state,
privacy address type, export JSON/CSV, `btmon` HCI capture as evidence.
WhisperPair verification and lab actions live on top of this model, not as a
separate scanner.

Proof: mock GATT (BlueZ example) read/write/notify; advertisement fixture;
model lookup; no write without consent; export redaction.

#### 12. Credential vault (Core, before M3)

Design: Secret Service (libsecret) backend; typed records (password, PSK, PIN,
hash, SNMP community, key); fields: project, label, username, secret, source
(captured/cracked/manual/imported), target, service, first_seen, last_used,
notes; reveal with confirmation + audit; clipboard auto-clear; reuse detection
(same secret across targets); report redaction by default; encrypted export
(optional passphrase) with explicit warning. No plaintext fallback: if the
keyring is unavailable, the vault is locked, not downgraded.

Proof: roundtrip with a test keyring; report has no secret; logs have no secret;
reveal is audited; a locked vault refuses to run Hydra/MSF with secrets.

#### 13. SMB/RDP/LDAP enumeration (Core)

Design: wrappers over nmap NSE scripts (`smb-os-discovery`, `smb-enum-shares`,
`smb-enum-users`, `smb-security-mode`, `smb2-security-mode`,
`rdp-enum-encryption`, `rdp-ntlm-info`, `ldap-rootdse`) with safe defaults and
timeouts; parse XML into host facts (domain, OS, shares, signing, guest, NLA,
cert, LDAP naming contexts). `smb-vuln-ms17-010` and similar crash-prone checks
are lab-only and are not part of the default profile; the safe default is
version/signing evidence plus the CVE pack's non-destructive probe. No brute
force by default; Hydra is a separate gated job. Map outputs to CVE pack
entries and report sections.

Proof: Samba/Windows fixtures (recorded XML) parsed; no live network; a
non-safe script is not offered.

#### 14. Camera/ONVIF discovery (Core/Later)

Design: ONVIF WS-Discovery (UDP 3702), RTSP OPTIONS on 554/8554, HTTP
fingerprints, vendor/model from ONVIF, snapshot test with ffmpeg (explicit
consent), credential test via Cameradar on scoped targets, inventory and
evidence. Do not store snapshots of people by default; redact/limit retention.

Proof: local mediamtx + ONVIF mock; parser fixtures; snapshot hash; no scan
outside scope.

#### 15. Attack graph (Core model, Later UI)

Design: assets (`wifi_ap`, `host`, `url`, `ble_device`, `camera`) and edges
(`associates`, `resolves`, `exposes`, `has_finding`, `authenticates`,
`captured`). Normalize keys: BSSID uppercase, IP canonical, URL scheme/host/
port/path, BLE address + type. Graph view: AP → clients, host → ports →
findings, credentials → hosts. Export GraphML/JSON. Use it in reports to show
lateral paths.

Proof: build a graph from a fixture project; counts match; no duplicate assets
for the same BSSID across runs.

#### 16–18 (shorter)

- **Hashcat upgrade:** `-m 22000`, `--status-json`, `--session`, `--restore`,
  rules/masks, GPU device selection, benchmark; store results as findings with
  evidence. Proof: known handshake + wordlist; cancel/resume.
- **MSF safety/sessions/workspace:** default `check`, auxiliary/scanner modules
  and payload generation; module execution is lab mode only. Explicit run,
  session list via `sessions -l`, per-project workspace metadata, `msfvenom`
  payloads with hashes; no auto-run. Proof: opening a module runs nothing; check
  output is parsed; a session appears and can be interacted with only in lab
  mode.
- **Rogue AP detection:** compare observed BSSIDs over time for same SSID with
  different OUI/BSSID, security downgrade (WPA3→WPA2/open), channel anomaly,
  captive portal probe, known evil-twin patterns; alert in project. Proof:
  fixture scan pairs; no false positive on a normal roam (same ESS, different
  BSSID with same OUI/security is normal).

#### 19–23 (later)

- **CLI/agent mode:** `stryker` subcommands mirroring modules, `--json`,
  `--project`, `--scope`, `--dry-run`, stable exit codes; `stryker mcp serve`
  exposes tools with confirmation for disruptive classes. Proof: golden JSON;
  CLI integration tests with fake tools; no privilege escalation.
- **Scheduling:** `stryker schedule add` writes a systemd user timer; the GUI
  shows next/last runs and diffs; no background daemon in the app.
- **Remote sensor:** signed enrollment, mTLS, job pull, artifact push, scope
  check on the sensor, heartbeat, version; UI sensor page. Proof: local two-
  process test; a job outside scope is refused; artifacts verify.
- **Content signing:** manifest with sha256/minisign, version range, rollback;
  apply to CVE pack, templates, Arsenal, report templates. Proof: tampered pack
  rejected; downgrade blocked; offline install works.
- **Plugin model:** only after content signing; sandboxed Python checks in a
  pinned venv, no shell, declared capabilities, resource limits; review flow.

#### 24–26 (drop / defer)

- **Rogue AP / captive portal creation:** high legal risk, credential capture
  conflicts with the product's non-destructive identity; if ever, lab mode with
  written authorization and no credential storage. Better to invest in
  detection.
- **Collaboration server:** different product; shared project bundles and
  reports cover most of it.
- **Local HTTP API:** prefer CLI JSON and MCP; a listener adds attack surface
  for little gain.

---

## 4. Prioritization and roadmap

### 4.1 What must exist before anything else

The dependency order is:

```
storage + project + scope
        │
        ├── job model + notifications
        │        │
        │        ├── runner + helper (argv, netns)
        │        ├── logs/audit/redaction
        │        └── reports/evidence
        │
        ├── import (Android)
        ├── vault
        └── content store (CVE pack, templates, Arsenal)
                 │
                 ├── Nuclei + template manager + CVE pack
                 ├── WiFi/PCAP/handshakes/hashcat
                 ├── LAN/SMB/RDP/camera
                 ├── BLE GATT/WhisperPair
                 └── retest/diff + report templates + graph
```

If the port ships WiFi before the project/evidence model, every capture and
finding becomes migration debt. The upstream code is the proof: adding reports
later would require re-parsing every module's preferences and filenames.

### 4.2 Mapping to the existing milestones

**M0 — Foundation (extended):**
- Project/scope schema and a thin GUI (create/select, scope editor).
- Job model, event stream, job center, notifications, restart recovery.
- Safe-mode classes and audit; runner refuses out-of-scope targets.
- Credential vault interface with a locked-by-default backend (storage
  implementation lands before M3 uses it for PSKs).
- Android import command/wizard.
- Toolchain manifest/Doctor (replace Core manager).

**M1 — Terminal, Dashboard, Nmap (plus):**
- Dashboard: active project, jobs, adapter health, recent findings, toolchain.
- Nmap: XML parsing (`-oX -`), structured host/port model, evidence, history.
- Logs: structured JSONL, redaction policy, per-project, audit separate.
- First-run setup (replaces App intro).

**M2 — LAN, Nuclei, SearchSploit, CVE pack (plus):**
- Non-root discovery + DeviceClassifier port; asset persistence.
- Nuclei with stable IDs, preserved `template-id`/request/response; template
  manager v1; content pinning.
- CVE pack schema + first 8–12 entries + fixtures.
- SMB/RDP/LDAP enumeration (safe NSE wrappers).
- Report v1 (JSON/Markdown), evidence hashes.
- Import from Android complete.

**M3 — WiFi, PCAP, handshakes, hashcat (plus):**
- Modern WiFi model (6 GHz, WPA3, width, PMF); adapter capability report.
- Capture/deauth/WPS on isolated adapter, bounded and audited.
- PCAP workspace, hc22000 extraction, hashcat jobs, handshake library.
- MAC changer profiles, restore on stop.
- Vault integration for PSKs/credentials (the vault itself is implemented
  before this milestone).

**M4 — MSF, Arsenal, Hydra, Cameradar, retest (plus):**
- MSF check-first, sessions, no auto-run; workspace per project.
- Arsenal as signed content; no empty-pattern success; argv only.
- Hydra with vault, quoting, lockout warnings; Cameradar pinned.
- Retest/diff, report templates, attack graph v1, ONVIF discovery.
- Rogue AP detection.

**M5 — BLE, GeoMac, CLI (plus):**
- BLE GATT explorer, advertisement history, Fast Pair model DB; WhisperPair
  verification/lab mode; HCI capture/evidence.
- GeoMac with Leaflet, tracks, CSV/GeoJSON, provider consent.
- CLI/agent mode (`--json`), MCP prototype; scheduling via systemd timer.
- Remote sensor prototype (optional).

**M6 — Packaging (unchanged):** package, polkit/sudo, content signing, docs,
pt-PT/en, screenshots, license audit.

### 4.3 MVP boundary (what "first usable" means)

MVP is not "all scanners". It is the smallest loop that produces trustworthy
output:

1. Create a project with scope and authorization reference.
2. Import existing Android captures/credentials/pins.
3. Run Nmap and the non-root LAN scan as jobs, with history and evidence.
4. Run Nuclei on one scoped URL with preserved finding IDs and request/response.
5. Build a Markdown/JSON report with redaction and hashes.
6. Open the terminal in the project directory; inspect logs and audit.
7. Doctor tells you what is missing (adapter, tools, polkit, hashcat).

WiFi, BLE, MSF and the rest are Core, not MVP, because they depend on the loop
and carry the highest legal/technical risk. If a WiFi demo is needed earlier,
build the scan-only model and the adapter Doctor in M1; the capture/deauth/WPS
path still waits for the project/scope/evidence substrate.

### 4.4 Effort summary

| Bucket | Content | Focused effort |
|---|---|---|
| Substrate | project, jobs, scope, audit, vault, import, report v1 | 3–4 weeks |
| Network core | LAN, Nmap XML, Nuclei + templates, CVE pack, SMB/RDP | 4–6 weeks |
| Wireless core | WiFi 6E model, capture/deauth/WPS, PCAP, handshakes, hashcat | 4–6 weeks |
| Content/BLE | BLE GATT/WhisperPair, GeoMac, cameras, Arsenal, MSF/Hydra | 4–6 weeks |
| Agent/report | retest, graph, templates, CLI/MCP, sensor | 4–8 weeks |
| Packaging | package, signing, docs, i18n | 1–2 weeks |

These overlap; the existing M0–M6 estimate (6–7 weeks to release) is optimistic
if the substrate is included. A realistic first usable release is 4–6 weeks,
and the full expanded product 12–16 weeks of focused work, with hardware tests
on the critical path.

### 4.5 Deltas to the current plan files

- `plan/features.md`: add rows for project/scope, job center, safe-mode/audit,
  Android import, report v1, retest/diff, Nuclei template manager, PCAP
  workspace, WiFi 6E inventory, BLE GATT explorer, and CLI. Each needs a user
  path and a proof, as the file already requires.
- `plan/features.md` "Dropped": add NetCut, OnlineHashCrack upload, Android
  `PROCESS_TEXT` inline activities, and the legacy `ScanLocalNetwork` /
  `ScanLocalDevice` code. The existing VNC/HID/USB rows stay.
- `plan/roadmap.md`: M0 gains project/scope, jobs, safe mode/audit, vault
  interface, import, and toolchain/Doctor; M1 gains Nmap XML and structured
  logs; M2 gains report v1 and SMB/RDP enumeration; M3 gains PCAP and modern
  WiFi; M4 gains retest/diff, report templates and rogue AP detection; M5 gains
  GATT/CLI.
- `plan/architecture.md`: add `projects.db` (projects/runs/observations/
  findings/evidence/jobs/audit), the content store (CVE/templates/Arsenal/
  reports), the CLI/MCP surface, the PCAP module, and the BLE GATT model.
- `plan/pitfalls.md`: add a row for each behavior in §5.2, with the check that
  locks it: list-position IDs (UUID test), empty matcher (runner test),
  auto-run (UI test that opening a module spawns no process), shell strings
  (argv guard), unpinned downloads (sha256 guard), always-mask logs (redaction
  policy test), broadcast deauth (scope/confirmation test).
- `plan/CONTEXT.md`: record the upstream commit `7590566` and this report as
  the inventory baseline; add the open questions in Appendix E.

---

## 5. What not to port

### 5.1 Code to drop

| Area | Files / size | Why | Replacement |
|---|---|---|---|
| VNC | `vnc/` 1,061 lines; `assets/install_xfce.sh`, `uninstall_xfce.sh`, `systemctl-shim` | Host is already a desktop; second XFCE session adds dependencies/attack surface | None (ADR-006) |
| HID/USB gadget | `hid/` + `usbarsenal/` 5,798 lines; `assets/hid/*`, `usb-attach.sh` | No `/sys/class/udc`; laptop cannot present as a gadget; Android configfs APIs | None |
| Chroot/QEMU/UML engine | `engine/` 8,573 lines; `appintro` 3,383 (install flow + slides); rootfs/QEMU assets | Native x86_64 tools are faster, use real hardware, no ARM images | Native runner + helper |
| Android terminal | `terminal/` 17,601 lines; `Xorg/`, `chrome-tabs/`, `NeoLang/` | Desktop has PTY and xterm.js; emulator/Xorg are Android plumbing | `xterm.js` + `portable-pty` |
| OTA/account/intro | `ota/` 1,122; `account/` 82; intro counted above; `PromoDialogs`, `NewsFragment` | APK self-update and marketing dialogs are not product features | Package manager + content updates |
| VM dashboard | VM card in `Dashboard`, `VmStatsCollector`, `VmRingView`; `SparklineView` is reusable | No VM | Job/adapter/project cards |
| WiFi guest/driver probe | `WifiGuestSetup`, `WifiDriverProbe`, `UmlUsb`, `UsbHostAccess` | Android kernel lacks drivers; Linux uses nl80211 | Adapter capability/Doctor |
| NetCut | `localnetwork/utils/CutNetwork.java`, `megacut.py` | Denial of service, no scope; contradicts non-destructive posture | ARP spoof detection, not cutting |
| Dead SMB checks | `localnetwork/exploits/CheckEternalBlue.java`, `CheckSmbGhost.java`, `CheckBlueKeep.java` | No callers; duplicate/inconsistent with Arsenal seeding | CVE pack entries |
| Dead LAN scanners | `localnetwork/utils/ScanLocalNetwork.java`, `ScanLocalDevice.java` | No callers; superseded by `AdvancedLocalScanner` / `NonRootScanner` | Rust discovery module |
| Android inline share targets | `GeoMacInline`, `MACChangerInline` (`PROCESS_TEXT`) | Android share-sheet affordance | Global hotkey/CLI if needed |
| OnlineHashCrack upload | `HandshakesAdapter.askEmailAndUpload` | Sends the capture and an email address to a third party, with no privacy warning | Opt-in external upload, not MVP |

### 5.2 Behaviors not to port

These are more important than the file deletions because they encode unsafe
assumptions:

1. **Auto-run on module open** (`ExploitLaucnher.onViewCreated` → `run -j`).
   Run only after an explicit action and scope confirmation; default to `check`.
2. **Empty success pattern** (`BasicExploitLaunch` + `RunExploitSheet`): require
   a non-empty matcher or an explicit "no matcher" state that never reports
   success. Detect exit code and expected artifacts.
3. **Broadcast, unbounded deauth** (`Wifi.runDeauth`, `runHS` with `mdk4 d`):
   targeted, counted, time-boxed; no broadcast by default; never automatic.
4. **Killing host network services** (`pkill wpa_supplicant`,
   `airmon-ng check kill` in rootless paths): the attack namespace must own
   only its adapter; never kill host `wpa_supplicant`, `NetworkManager` or
   `dhcpcd`.
5. **Unpinned downloads** (`install/InstallService`, `WordlistDownloader`,
   `ExploitDbInstaller`): pin versions and sha256; show the exact source.
6. **Plaintext credential export** (`WiFiHistoryFragment.exportNetworks`):
   encrypted or vault-backed export, explicit reveal.
7. **Always-masking MACs** (`LogStore.mask`): redaction must be policy-driven
   and must also cover secrets; do not silently rewrite unrelated evidence.
8. **List positions as IDs** (`Core.addSite/deleteSiteByPosition`,
   `deleteExploit(int)`): stable UUIDs.
9. **Shell strings as the execution interface** (`Core.customCommand`,
   `AdvancedProcess`, `ScanTarget`, `HydraEngine`, `Exploit.genereteLaunchCommand`):
   argv arrays only; the helper never invokes a shell.
10. **Self-uninstall / destructive cleanup** (`SettingsHomeFragment` `pm uninstall`):
    only the package manager removes the app; project deletion is scoped.
11. **Magic notification IDs / index-based job cancellation** (Nuclei site id,
    brute `notificationSeq`): stable job IDs.
12. **Settings as schema** (hundreds of untyped preference keys): typed config
    with migration.

---

## 6. First implementation backlog

Ordered by dependency; each item names the proof that closes it.

1. **Project/scope schema + CLI skeleton**
   `~/.local/share/stryker/stryker.db`, migrations, `stryker project create`.
   Proof: create two projects, same BSSID, no shared rows; delete one.
2. **Job runner + events + cancel**
   argv-only runner, process group, timeout, JSON events, `jobs` table.
   Proof: fake tool emits stdout/stderr; cancel kills group; exit recorded.
3. **Scope guard + audit**
   Normalize CIDR/BSSID/URL; reject out-of-scope; audit JSONL.
   Proof: out-of-scope job rejected before spawn; destructive action requires
   confirmation; audit line exists.
4. **Notifications + job center UI**
   OS notification on terminal state; in-app list; restart recovery.
   Proof: long fake job; notification once; interrupted job after restart.
5. **Android import**
   Directory detection, captures, CSV, GeoMac JSON, wordlists, logs.
   Proof: fixture tree; idempotent; report redacts imported passwords.
6. **Structured logs + redaction**
   JSONL, `job_id`, `project_id`, secret/MAC/BSSID policies, audit separation.
   Proof: a Hydra `-p` value never appears; export verifies.
7. **Nmap XML + history**
   `-oX -`, host/port/script model, runs, evidence.
   Proof: fixture XML; two runs produce a diff-ready model; cancel works.
8. **LAN discovery port**
   mDNS/SSDP/NetBIOS/SNMP/rDNS/TCP connect + DeviceClassifier.
   Proof: fixtures for each resolver; a mock host is classified with evidence.
9. **Nuclei model + template manager v1**
   Stable IDs, `template-id`/request/response, pinned templates, run history.
   Proof: local vulnerable/patched fixtures; exact findings; provenance.
10. **CVE pack v1**
    Schema + 8 entries + fixtures + runner.
    Proof: guard; vulnerable/patched pairs; no network in CI.
11. **Report v1**
    Project snapshot → Markdown/JSON, evidence hashes, redaction.
    Proof: fixture report; hash verify; no secrets.
12. **Vault**
    Secret Service, locked by default, audit reveals, redaction.
    Proof: roundtrip; report/log have no secret; locked vault refuses jobs.
13. **WiFi model + adapter Doctor**
    `iw` scan parser + capability report; 6 GHz/WPA3/width/PMF.
    Proof: fixtures for each band/security; adapter report refuses unsupported.
14. **Capture/deauth/WPS on isolated adapter**
    Namespace lifecycle, targeted capture, bounded deauth, WPS engine port.
    Proof: hwsim monitor/capture; `wlo1` stays connected; kill -9 recovery.
15. **PCAP + hashcat**
    pcap/pcapng parser, hc22000 extraction, hashcat job, handshake library.
    Proof: fixtures; known handshake cracked; resume/cancel.
16. **BLE GATT + WhisperPair**
    Scan history, GATT explorer, model DB, verification; lab mode.
    Proof: mock GATT; advertisement fixture; no writes without consent.
17. **MSF safe mode**
    Check-first, no auto-run, sessions, per-project workspace.
    Proof: open module runs nothing; check parsed; session listed.
18. **Retest/diff**
    Stable keys, baseline/current, report delta.
    Proof: fixture two runs; new/still/fixed/regressed exact.
19. **CLI/agent mode**
    Subcommands, `--json`, stable exit codes, MCP serve.
    Proof: golden outputs; fake tools; no privilege escalation.
20. **Packaging + content signing**
    Arch package, desktop file, polkit/sudo, signed content, docs.
    Proof: clean install; tampered content rejected; doctor green.

---

## Appendix A — source map

| Module | Entry points | Models / helpers |
|---|---|---|
| Dashboard | `dashboard/Dashboard.java`, `WiFiHistoryFragment.java` | `StoredAdapter`, `NewsFragment`, `SparklineView`, `VmRingView`, `AuroraView` |
| WiFi | `wifi/Wifi.java`, `ScanWifi.java`, `WiFIAdapter.java` | `wifi/attack/AttackMonitor`, `AttackKind`, `AttackStage`, `AttackMetric`; `utils/MonitorManager`; `custom/WiFINetwork`; `custom/UsbDev` |
| Handshakes | `handshakes/HandshakeStorage.java`, `HandshakesAdapter.java` | `CaptureInfo`, `handshakes/utils/BruteHandshake`, `BruteJobs`, `BruteStopReceiver`, `CrackOutcome` |
| MAC | `macchanger/MACChangerFragment.java`, `MACChangerInline.java` | `assets/changemac` |
| WhisperPair | `wpair/WpairFragment.java`, `WpairScanner.java` | `FastPairExploit`, `VulnerabilityTester`, `FastPairDevice`, `BluetoothAudioManager`, `WpairLog`, `WpairTerminal`, `WpairRecordingsFragment` |
| Local network | `localnetwork/LocalMain.java`, `LocalAdapter.java` | `localnetwork/utils/AdvancedLocalScanner`, `HostSweep`, `CutNetwork`, `NmapReportGenerator`; `nonroot/*`; dead: `ScanLocalDevice`, `ScanLocalNetwork` |
| Nmap | `nmap/NmapScanner.java` | `nmap/utils/ScanTarget.java` |
| Nuclei | `nuclei/NucleiMain.java`, `NucleiScanService.java`, `NucleiReport.java` | `FindingsAdapter`, `TargetsAdapter`, `NucleiTerminal`, `InstallNuclei`; `custom/Site`, `NucleiItem` |
| Arsenal / SearchSploit | `arsenal/ArsenalFragment.java`, `ArsenalHubTab.java`, `ArsenalDatabaseTab.java` | `AddExploitSheet`, `RunExploitSheet`, `ExploitDbInstaller`, `SploitAdapter`, `SploitDetailSheet`; `searchsploit/ExploitWebview`; `custom/Exploit`, `AdvancedExploit`, `Sploit` |
| Metasploit | `metasploit/Metasploit.java`, `InstallMetasploit.java`, `ExploitLaucnher.java`, `SetValues.java`, `PayloadGenerator.java` | `metasploit/utils/MetasploitUtils`, `MsfRpcConsole`, `MsfUtilsHelper`; `adapters/ExploitAdapter`, `ValueAdapter`; `custom/MsfExploit`, `Argument` |
| GeoMac | `geomac/GeoMac.java`, `GeoMacInline.java` | `GeoLookup`, `AppleWloc`, `GeoHooks`; `store/GeoStore`; `model/GeoPin`; `io/GeoExporter`; `ui/GeoMarkers` |
| Core manager | `coremanger/CoreManager.java` | `CoreAdapter`; `engine/Apt`; `install/InstallService` |
| Terminal | `terminal/src/main/java/com/stryker/terminal/ui/term/NeoTermActivity.kt`, `services/NeoTermService.kt` | `backend/TerminalEmulator`, `TerminalSession`, `frontend/session/view/TerminalView`; `NeoTermBridge` |
| Wordlists | `wordlists/WordlistsFragment.java` | `WordlistStore`, `WordlistCatalog`, `WordlistDownloader`, `WordlistGenerator`, `WordlistNormalizer`, `WordlistPickerDialog`, `WordlistPreviewDialog`, `BuiltinLists` |
| Hashcrack | `hashcrack/HashCrackDialog.java` | `HashCracker`, `HashType` |
| Hydra | `hydra/HydraDialog.java`, `HydraInstall.java` | `HydraEngine` |
| Cameradar | `cameradar/CameradarInstall.java` | `localnetwork/LocalAdapter.radarDialog`; `install/InstallService.cameradarCommands` |
| Settings | `settings/SettingsNew.java`, `SettingsHomeFragment.java`, `SettingsChangeInterfaces.java`, `VmSettingsFragment.java` | `settings/commands/CustomCommandsWifi`, `CommandsAdapter`; `utils/Core` preferences |
| Logs | `logger/LoggerFragment.java` | `LogStore`, `LogEntry`, `LogFilter`, `LogTool`, `Logger`, `LoggerAdapter` |
| Intro/OTA | `appintro/AppIntroActivity.java`, `ota/UpdateManager.java` | `slides/*`, `install/*`; `ManifestService`, `RemoteManifest`, `NotificationPoller`, `UpdateScheduler`, `UpdateWorker`, `VerifiedDownloader`; `engine/DeviceCapabilities` |
| Out of scope | `vnc/*`, `hid/*`, `usbarsenal/*`, `engine/*` | — |

## Appendix B — suggested data model

```
projects(id, name, client, authorization_ref, starts_at, ends_at,
         scope_json, exclusions_json, retention_days, created_at)
targets(id, project_id, kind, key, label, first_seen, last_seen, tags_json)
assets(id, project_id, kind, key, label, attributes_json, first_seen, last_seen)
asset_edges(id, project_id, src_asset_id, dst_asset_id, kind, evidence_id)
runs(id, project_id, kind, tool, tool_version, argv_json, config_hash,
     started_at, ended_at, status, exit_code, log_path)
observations(id, run_id, asset_id, key, value_json, severity, evidence_id)
findings(id, project_id, run_id, key, title, severity, cvss, cve,
         template_id, matcher, status, description, remediation, refs_json)
evidence(id, project_id, run_id, sha256, size, mime, path, source,
         command_json, captured_at, redactions_json)
credentials(id, project_id, label, kind, username, secret_ref, source,
            target, service, first_seen, last_used, notes)
jobs(id, project_id, kind, state, progress, argv_json, target,
     started_at, ended_at, exit_code, log_path, cancel_token, resume_token)
audit(id, ts, project_id, actor, action_class, target, argv_json, result)
```

Stable keys: WiFi BSSID uppercase colon; host IP canonical + MAC if known; URL
normalized scheme/host/port/path; BLE address + address type; camera host +
ONVIF endpoint; credential `(kind, username, target, service)`.

Finding keys: Nuclei `(template_id, matched_at, matcher)`; CVE
`(entry_id, target, port)`; Nmap `(host, port, proto, service, version)`;
WiFi `(bssid, security, wps_state)`; BLE `(address_type, address, model_id,
check)`; camera `(host, check, path)`.

## Appendix C — upstream README vs code

| README claim | Code reality |
|---|---|
| "on-device cracking via Hashcat" | aircrack-ng only (`handshakes/utils/BruteHandshake.java`) |
| "GeoMac ... WiGLE-style export (KML/CSV)" | KML + JSON only (`geomac/io/GeoExporter.java`) |
| "MAC changer ... persistent profiles" | last input + pending MAC in prefs; no profiles |
| "Nmap ... custom scripts, NSE, exported reports" | chips only (`-sC`), text save, no NSE browser |
| "Core manager ... mount/unmount/repair" | apt/pip/tool installs; mount/delete live in Settings/Intro |
| "Multi-target Nuclei scans" | one URL per site; list of single-target sites |
| "Handshake ... export to OnlineHashCrack" | yes, uploads capture + email to a third party |
| "WhisperPair ... full exploit chain" | yes, but Android GATT/private-API dependent; no GATT explorer |
| "Rootless engine ... QEMU/UML" | real, but irrelevant to the Linux port |

## Appendix D — Android export/import matrix

| Artifact | Android path | Import action |
|---|---|---|
| Handshakes/PMKID | `/sdcard/Stryker/captured/*.cap` or `*.pcap` | Verify, hash, store in handshake library, attach to project |
| Saved networks | `/sdcard/Stryker/saved_networks.csv` | Parse to vault (warn plaintext), mark source `imported` |
| GeoMac pins | `/sdcard/Stryker/geomac/export-*.json` or `.kml` | Merge into project map, dedupe by BSSID |
| Wordlists | `/sdcard/Stryker/wordlists/*` | Copy with category detection, compute sha256 |
| Arsenal scripts | `/sdcard/Stryker/exploits/*` | Import as draft Arsenal content; require review |
| Nmap text | `/sdcard/Stryker/nmap/*.txt` | Attach as evidence; optionally parse |
| MSF text | `/sdcard/Stryker/msf/*.txt` | Attach as evidence |
| Hydra logs | `/sdcard/Stryker/hydra/*.log` | Attach as evidence; extract credentials with confirmation |
| Nuclei logs | app external `nuclei-logs/nuclei-*.log` | Best-effort JSONL findings; target from the log header |
| Preferences / last LAN scan / Arsenal metadata / Nmap history | encrypted prefs (Android Keystore) | Not importable; document the limitation |

## Appendix E — open questions for the implementation

1. Which external adapter model, and does it support 6 GHz monitor/injection?
   The Doctor must measure, not assume.
2. Does the internal RTL8852BE inject on the current kernel? The app must
   report capabilities and never select the internal interface for attacks.
3. Is a Secret Service provider guaranteed on Omarchy (gnome-keyring/KWallet)?
   If not, the vault must ship a locked fallback (age/argon2) with explicit
   unlock, not plaintext preferences.
4. Should MSF be installed by default? It is heavy and the check-first flow is
   more valuable than a module browser; consider optional.
5. Which report templates are required by the owner's clients? Start with
   executive + WiFi + internal + web; add BLE when the module ships.
6. Is a remote sensor worth the protocol surface, or is signed capture import
   enough for the first year? Decide after M4.
7. Does the owner want agent/MCP access to disruptive actions, or only
   observe/report actions? Default should be observe-only.
