# Architecture

## Shape

```
Tauri window (WebKitGTK)
  React 19 + TypeScript UI
  Zustand stores, typed IPC client
        │  tauri::command / events
        ▼
Rust backend (unprivileged)
  Runner, parsers, storage, tool registry, BLE, CVE content
        │  pkexec / sudo
        ▼
crucible-helper (root-owned, argv allowlist)
  ambient capabilities, network namespace, no shell
        │  execve
        ▼
native tools: nmap, aircrack-ng, reaver, hashcat, msfconsole, ...
```

The webview never runs a command. The backend never builds a shell string. The
helper never accepts a shell string. Every layer validates the layer below it.

## Frontend

- `src/app/` — router, shell, drawer, theme, error boundary.
- `src/features/<module>/` — page, components, store, types, tests.
- `src/platform/` — typed Tauri client, event bridge, file dialogs, clipboard.
- `src/components/` — Card, Pill, Metric, Console, Sheet, Confirm, EmptyState.
- `src/i18n/` — `en.ts` source strings, `pt-PT.ts`.
- One store per feature; no component owns long-lived process state.
- `useEffect` is banned by ESLint. The only exception is
  `src/platform/effects.ts`, for third-party DOM integration.
- Long-running jobs are represented by a `Job` store keyed by `job_id`; output
  arrives as typed events, not by polling.

Pages:

```
Dashboard, Terminal, Wifi, Handshakes, LocalNetwork, Nmap, Nuclei,
CvePack, Arsenal, Metasploit, SearchSploit, Wordlists, Hashcrack,
Hydra, Cameradar, Ble, GeoMac, Toolchain, Logs, Settings, About
```

No VNC page. No account page. No Android intro.

## Rust backend

Suggested crates: `tauri`, `serde`, `serde_json`, `tokio`, `portable-pty`,
`rusqlite`, `reqwest`, `roxmltree`, `csv`, `regex`, `thiserror`, `tracing`,
`directories`, `which`, `nix`, `rtnetlink`, `bluer` (BlueZ scan/GATT/pairing), `zbus`
(BlueZ specifics), `sha2`, `uuid`, `notify`, `base64`, `toml`.

Modules:

- `runner` — spawn an argv array, stream stdout/stderr as events, cancel by
  process group, enforce timeouts, never invoke a shell.
- `terminal` — local PTY sessions, base64 output events, resize, close/reap;
  user shell only, no root.
- `jobs` — JSONL job logs and a persistent sink; `storage` owns SQLite projects,
  jobs, FTS5 search and private paths.
- `privilege` — locate/verify `crucible-helper`, build JSON requests, stream
  responses, map errors.
- `tools` — manifest, detection, version parsing, install methods, doctor.
- `netns` — attack interface lifecycle and crash recovery (see below).
- `wifi` — scan, monitor, capture, deauth, WPS, MAC changer.
- `handshakes` — capture metadata, verification, cracking jobs.
- `nmap`, `nuclei`, `searchsploit`, `msf`, `hydra`, `cameradar`.
- `lan` — discovery, neighbour table, device evidence.
- `ble` — scan, advertisements, GATT, WhisperPair state machine.
- `cve` — load/validate/run content entries.
- `arsenal` — template validation and execution.
- `storage` — XDG paths, atomic JSON/TOML, SQLite migrations.
- `logs` — ring buffer, JSONL, redaction, diagnostics export. Safety Mode
  changes record timestamp, previous/new mode, user, cancelled job IDs and tool
  names; no targets or output. CVE evidence has configurable levels:
  `minimal` (status/confidence/reason), `standard` (default: structured,
  redacted product/version/HTTP fields and hashes), `full` (request/response,
  secrets included, local 0600, explicit warning) and `custom` (field
  selection). The level can be set globally and overridden per run, both upward
  and downward. Nothing is uploaded.
- `reports` — Markdown/JSON/CSV/KML evidence bundles, plus a read-only
  teaching review bundle (HTML + JSON, no executable lab content).
- `projects` — every run belongs to a project; an implicit `Scratch` project is
  always present so quick runs need no setup. Items can be promoted to a real
  project later.
- `search` — SQLite FTS5 index over projects, targets, runs, findings, evidence,
  CVE IDs, tools, lab sessions and reports. Global by default with a project
  filter; inside a project the default is project-scoped with a “search all”
  toggle. It indexes only the current evidence level; full-evidence text is
  indexed only when that level is enabled and is excluded from exports unless
  explicitly included.

## Runner contract

```json
{"job":"01J...","tool":"nmap","args":["-Pn","-sT","127.0.0.1"],
 "cwd":"/home/user","env":{"LC_ALL":"C"},"timeout_ms":900000}
```

Events:

```json
{"job":"01J...","event":"started","pid":1234}
{"job":"01J...","event":"stdout","line":"..."}
{"job":"01J...","event":"stderr","line":"..."}
{"job":"01J...","event":"exit","code":0}
```

Rules:

- `args` is a `Vec<String>`, never a concatenated command.
- Cancel sends SIGINT to the process group, waits, then SIGKILL under one
  shared patience.
- A job is done when `exit` arrives and the child is reaped; the UI never
  guesses from a timer.
- Output lines are capped in memory; the full log goes to JSONL if enabled.

## Privilege helper

`crucible-helper` is installed at `/usr/lib/crucible/crucible-helper`, owned by
root, mode 0755. It is invoked as:

```
pkexec /usr/lib/crucible/crucible-helper
```

with a JSON request on stdin. M0 implements only `self-check`. The earlier
generic `run` verb and its 14-binary allowlist were removed: a root process that
accepts arbitrary argv for tools such as `nmap --script` or `msfconsole -r` is a
root code-execution gateway, not a privilege boundary.

Future verbs are added one at a time, with typed fields and a narrow handler:
`netns.start`, `netns.exec`, `netns.stop`, `netns.recover`, `net.managed`,
`net.mac`, `system.info`. Each handler:

1. Reads one request, rejects unknown fields and oversized payloads.
2. Performs only the named operation; there is no generic `run`.
3. If the verb must execute a tool, canonicalises the path, requires a
   root-owned regular file outside group/world-writable directories, validates a
   per-tool option policy, drops to the invoking UID (`PKEXEC_UID` or
   `SUDO_UID`), sets only the requested ambient capabilities, and `execve`s it.
4. Performs root-only actions directly, never by shell.
5. Writes an audit line with UID, verb, tool, and arguments (secrets redacted).
6. Bounds output and forwards SIGINT/SIGTERM to the child process group.

Capabilities: `CAP_NET_RAW`, `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE` only.
`CAP_SYS_ADMIN` is not granted to tools. The helper itself runs as root only
for netns and interface operations.

If polkit has no agent, the setup screen explains how to install
`hyprpolkitagent` or offers the optional sudoers rule for the helper. The owner
authorized passwordless sudo; the rule is still scoped to the helper path.

## Network isolation

State machine:

```
Host -> Preparing -> Isolated -> Monitor -> Running -> Stopping -> Restoring -> Host
                         └──────────── failure -> Recovering -> Host
```

- External attack interface (default): a USB WiFi adapter identified by
  `/sys/class/net/<if>/device` resolving under a USB bus and by its phy. The
  user selects it once; the app stores MAC and phy path, not just the unstable
  name. It is moved to the attack namespace.
- Internal interface: the interface carrying the default route (`wlo1`). It
  stays in the host namespace and is not used for attack traffic by default.
  If the user has no external adapter and accepts the risk, **Shared adapter
  mode** may use it with a capability probe and an action matrix; see below.
- Preparation: stop only the attack interface's NetworkManager management
  (`nmcli device set <if> managed no`), create netns `crucible-attack`, move the
  whole wiphy into it (`iw phy <phy> set netns name crucible-attack`). Moving the
  netdev with `ip link set <if> netns ...` is invalid for cfg80211 wireless
  interfaces: the kernel marks them `netns_local`/`netns_immutable`.
- Regulatory domain and rfkill are global. The helper changes rfkill only for
  the target wiphy, watches regulatory changes for the duration of the job, and
  restores the previous domain. `airmon-ng check kill` is forbidden because it
  kills host networking processes.
- Monitor: inside the namespace, `ip link set <if> down`, `iw dev <if> set type
  monitor`, `ip link set <if> up`. Channel and regulatory domain are explicit.
- Run: capture/deauth/WPS tools execute inside the namespace. Tools that kill
  `wpa_supplicant`, `NetworkManager`, or `dhcpcd` by name are forbidden; the
  WPS Python engine is patched to target the isolated interface only.
- Stop: signal tools, close PCAP files, move the wiphy back to the host
  namespace, restore type/MAC/rfkill/regulatory state, `nmcli device set <if>
  managed yes`, reconnect if it was connected before.
- Recovery: on app start and on helper start, detect a stale `crucible-attack`
  namespace or a monitor interface and restore it. A kill -9 test proves
  recovery.
- Verification: after every stop, assert that the internal interface still has
  its default route and carrier, and that a TCP connection to a known local
  address (gateway or host) succeeds. No internet dependency.

### Shared adapter fallback

When no external adapter is available, the user may opt into using the primary
interface. This is not the isolated profile: the UI labels it **Shared adapter**
and warns that normal connectivity may drop.

1. Static probe: `iw phy <phy> info` for modes, bands, channels and AP support;
   `ethtool -i` for driver/model; `rfkill` state.
2. Transient monitor probe: try `iw dev <if> interface add crucible-mon type
   monitor`; if it works, the primary interface stays managed. If it fails,
   offer a type change only as an explicit shared-mode action, with restore.
3. Injection probe: one `aireplay-ng --test crucible-mon` attempt, no target;
   the result enables or hides deauth/WPS.
4. AP mode: static capability only; no AP is started by the probe.
5. Restore: remove the transient monitor interface, restore type/MAC/rfkill/
   managed state, and prove the primary link.

Action matrix:

| Proven capability | Allowed |
|---|---|
| managed only | scan |
| monitor | scan, capture |
| monitor + injection | scan, capture, deauth, WPS |
| AP | rogue AP (future) |
| no monitor | no capture/deauth/WPS |

The app never claims shared mode is isolated. It hides actions the probe did not
prove.

Development without hardware: `scripts/dev-hwsim.sh start` loads
`mac80211_hwsim radios=2`, moves one radio into the namespace, and lets the
capture/monitor code run. `scripts/dev-hwsim.sh stop` removes it. CI uses fake
runners, not kernel modules.

## WiFi modules

- Scan: `iw dev <if> scan` inside the namespace; parse BSS/SSID/signal/security.
- Capture: `airodump-ng <if> -w <dir> --output-format pcap,csv --update 1`;
  parse CSV for APs/clients; verify handshakes with `aircrack-ng` or
  `hcxpcapngtool`.
- Deauth: `aireplay-ng --deauth <count> -a <bssid> [-c <client>] <if>`;
  explicit target, bounded count, no broadcast by default.
- WPS: `wash` for discovery; port `pixie.py` from `/CORE/PixieWps` with a Linux
  radio layer (iw/nmcli/rfkill) replacing the Android `svc wifi` and MTK
  paths. Keep its `CRUCIBLE:` JSON events.
- MAC changer: `macchanger` or `ip link set address` on the attack interface;
  restore on stop.
- Crack: `aircrack-ng -w <list> -b <bssid> <cap>` or `hashcat -m 22000`; live
  progress, cancel, result storage.

## Metasploit

Two profiles:

- **Normal** — the installed `msfconsole` in a PTY, plus a curated preset file
  for the common workflows, a live module browser (`show exploits`,
  `show auxiliary`), `msfvenom`, payload history, sessions, and explicit
  installation of user modules into the MSF module path. The app does not filter
  modules; once installed, a user module runs under the same Metasploit
  privileges and is not controlled by Crucible.
- **Lab** — guided exercises against a disposable local target: full console,
  walkthrough, reset, and the lab network guard.

The boundary is the code we write, not the user's tool. Crucible does not
implement its own remote-command channel; it exposes the installed Metasploit
framework. The lab guard applies only to lab targets; normal MSF targets are the
user's responsibility under `TERMS.md`.

## BLE and WhisperPair

- `bluer` over BlueZ D-Bus for scanning, advertisement manufacturer data,
  connect, GATT, pairing and adapter state.
- A `GattTransport` trait lets the protocol engine run against a simulator.
- `zbus`/BlueZ as a fallback for anything `bluer` does not expose; HCI capture
  via `btmon -w`.
- Fast Pair service UUID `0xFE2C`; model ID, anti-spoofing key, account key
  filter, and the CVE-2025-36911 verification path.
- Default mode: passive scan plus firmware evidence. Destructive/Lab Mode
  unlocks the valid key-based-pairing probe, account-key writes, and HFP capture.
  It is a global setting, not a per-device consent dialog. A `LabSession` still
  limits the tool to one named device at a time for reliability.
- BLE privacy levels, configured globally:
  - **A (default)**: no account-key persistence; HFP only in the lab, local file,
    no upload.
  - **B**: account keys encrypted locally (OS keyring or user passphrase), no
    export; HFP only in the lab, local file, no upload.
  - **C**: encrypted local account keys; HFP capture in normal or lab mode, with
    an optional upload to a user-provided endpoint. Upload is explicit per run,
    TLS, never a default endpoint, and audited. C still requires Destructive
    mode for normal-device HFP.
- Account keys are never logged or uploaded. A delete action removes the local
  encrypted store. HFP audio is never uploaded without the C setting and an
  explicit run action.
- Expansion: advertisement history, GATT explorer, model ID database, RSSI
  timeline, export, BLE PCAP evidence.
- All device addresses are redacted in exports unless the user opts in.

## CVE pack

`content/cve-pack/index.json` lists entries. The pack has `pack_version`,
SHA-256 and an Ed25519 signature; updates are explicit, verified and never
silent. A newer pack is refused if the app is too old or the signature fails.
Each entry:

```
content/cve-pack/CVE-2022-27255/
  meta.json
  check.py
  README.md
  fixtures/
```

`meta.json`:

```json
{
  "id": "CVE-2022-27255",
  "title": "Realtek SIP ALG fingerprint and crash demo",
  "severity": "critical",
  "cvss": 9.8,
  "module": "lan",
  "kind": "python",
  "mode": "safe",
  "variants": [
    {"id": "fingerprint", "mode": "safe", "entrypoint": "check.py"},
    {"id": "crash", "mode": "destructive", "entrypoint": "crash.py",
     "warning": "May reboot or brick the router. Owned lab devices only."}
  ],
  "timeout_ms": 15000,
  "affected": ["Realtek SDK ..."],
  "references": ["https://..."],
  "probe": "Safe variant fingerprints the management page and firmware.",
  "false_positive": "A patched device returns ...; a crash alone is not proof.",
  "requires": ["python3"],
  "evidence": ["response", "version"]
}
```

Checks print one JSON result:

```json
{"status":"vulnerable","confidence":"confirmed","evidence":{"banner":"...","packet":"..."}}
```

`status` is `vulnerable`, `safe`, `unknown`, `error`, or `skipped`.
`safe` requires negative evidence: the patched version is confirmed and the
negative behavior is observed on the target. Version-only evidence yields
`likely` confidence, not `safe`. A timeout, WAF, unsupported protocol, or
unknown build is `unknown`, never `safe`. Confidence is `confirmed`, `likely`,
or `unknown`.
Exit 0 for a completed check regardless of status; non-zero only for a tool
failure. Web checks reuse Nuclei templates; raw-socket checks live in Python
under a pinned venv; Rust-native checks are allowed when they are simple.

An entry has one or more variants tagged `safe`, `intrusive`, or `destructive`.
The global Safety Mode gates them: `safe` always runs, `intrusive` needs Lab
mode, `destructive` needs Destructive mode and always shows a warning. The CVE
list is filtered by mode: an entry with no variant for the current mode is not
rendered at all, not shown disabled. Guards reject a destructive variant without
a warning, a missing probe, missing false-positive evidence, or a non-http(s)
reference. Each entry has fixtures for the vulnerable, patched, and ambiguous
cases. CI never scans the internet.

## Arsenal

Entries are JSON with `name`, `description`, `command`, `args`, `variables`,
`requires`, `risk`, `references`, `mode: safe|destructive`. Variables are
`{IP}`, `{PORT}`, `{MAC}`, `{GW}`, `{MASK}`, `{USER}`, `{PASS}`, `{WORDLIST}`.
The runner substitutes values into an argv array, never into a shell string.
Commands that inherently need a shell are shown in a terminal for the user to
run; the helper never runs them as root.

## Storage

```
~/.config/crucible/settings.json
~/.local/share/crucible/
  captured/  hs/  reports/  wordlists/  ble/  tools/  venv/
  arsenal.json  captures.sqlite  toolchain.json
  projects/  reports/  search.sqlite
~/.cache/crucible/
  tiles/  downloads/
~/.local/state/crucible/
  logs/crucible.jsonl  jobs/
```

Atomic writes: write a temp file in the same directory, fsync, rename. Never
modify an original capture or wordlist. SQLite uses WAL and migrations.

## Toolchain

`tools.json` manifest fields: `id`, `binary`, `package`, `version_args`,
`install` (`pacman`, `static`, `aur`, `pipx`), `sha256`, `url`, `caps`,
`required_by`, `optional`. The Toolchain page shows installed/missing/outdated,
the exact command, size, and a Doctor tab.

Doctor checks: distro, kernel, `iw` monitor support, injection test, adapter bus,
namespace recovery, polkit agent, sudo rule, `CAP_NET_*`, OpenCL devices, BLE
adapter, disk space, and `wlo1` connectivity.

## Testing and proof

- `scripts/test.sh` is the only command needed: guards, ESLint, Vitest, Rust
  fmt/clippy/test, content fixture tests, link check.
- Fake tools in `tests/fixtures/bin/` prove parsers and cancellation without
  touching a network.
- Hardware tests are explicit scripts, never CI: monitor on/off, capture,
  deauth against a lab AP, `wlo1` connectivity, BLE scan.
- UI proof: Playwright for the web build with a mocked IPC; `grim`/Hyprland for
  the real Tauri window.
- Lean models for critical pure logic: Safety Mode visibility, evidence/audit
  levels, job and isolation state machines. Each model is tied to the real code
  by a differential test over random inputs.
- Mutation testing on the diff before merge/sprint gate: `cargo-mutants` for
  Rust, a TypeScript mutation runner for the UI. Survivors are killed or
  explicitly accepted with a reason.
- Release proof bundle: test log, mutation report, model results, screenshots,
  hardware-test notes and a clean install transcript.

## What is not ported

- Android chroot/QEMU/UML engine, `su`/`chroot_exec`, rootfs images.
- Android terminal emulator, NeoLang, Xorg, chrome tabs.
- Android permissions, intents, foreground services, APK OTA, account page.
- USB gadget/HID and USB Arsenal (no UDC on the reference host).
- VNC.
