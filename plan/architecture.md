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
- `terminal` — local PTY sessions, base64 output events, bounded per-session
  transcript, resize, close/reap; user shell or a trusted fixed-argv program
  such as `msfconsole` via `open_program` with scrubbed environment, no root.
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

Implemented in `src-tauri/src/msf.rs`, `src-tauri/src/msf_lab.rs` and the lazy
`MetasploitPage`; Safety Mode does not gate any Metasploit path.

- **Normal** — the installed `msfconsole` in a PTY (`msf_console_open`, fixed
  empty argv, scrubbed environment, bounded transcript), embedded curated
  presets (`content/msf/presets.json`, inert command snippets), a live module
  browser (`msf_modules` runs `msfconsole -q -x "show exploits; exit"` or
  `"show auxiliary; exit"` through bounded `capture_argv` and documented table
  parsing), `msfvenom` (`msfvenom_options`/`msfvenom_plan`/`msfvenom_run`/
  `msfvenom_verify`/`msfvenom_payloads` with payload/format/LHOST/LPORT
  allowlists, exact argv validation in `run_job`, private `payloads/` output,
  0600 verification and SHA-256 history), sessions (`msf_sessions` runs
  `-q -x "sessions -l; exit"`; interaction stays in the raw console), and
  explicit user module install (`msf_module_install` accepts an absolute folder,
  `.rb` file or `.zip`, validates paths/symlinks/sizes, copies `.rb` files into
  private 0600 `msf/modules`, warns that Crucible does not filter/control and
  never auto-runs them; `msf_module_list`/`msf_module_remove`). The app does not
  filter modules; installed modules run under the same Metasploit privileges.
- **Lab** — embedded guided exercises (`content/msf/exercises.json`,
  `msf_lab_exercises`), a disposable app-owned loopback HTTP fixture
  (`127.0.0.1:0`, `Server: CrucibleLab/1.0`, private 0600 request state), a
  loopback-only target guard (`validate_lab_host`/`validate_lab_target`) that
  refuses public IPs, other private ranges, IPv6, hostnames, host interface
  names and mismatched ports before storing a session, a transcript/code
  snapshot store (`msf_lab_sessions`), raw lab console, reset (clears target
  state only; keeps transcript/code) and replay (new session/run id; old record
  marked `replayed`).
- Storage schema v7 adds `msf_modules`, `msf_payloads` and `msf_lab_sessions`
  with validation, row caps and a v6→v7 migration preserving existing rows.
- The lab target is a harness for M4; the rootless Podman lab runner and
  vulnerable Tier 1 containers remain M4B.

The boundary is the code we write, not the user's tool. Crucible does not
implement its own remote-command channel; it exposes the installed Metasploit
framework. The lab guard applies only to app-mediated lab targets; normal MSF
targets are the user's responsibility under `TERMS.md`.

## Local lab (M4B)

The lab is a separate surface from Safety Mode. Content lives in
`content/lab/<slug>/` with schema `crucible.lab/v1` (`lab.json`, `README.md`,
`patch.md`, `detect.md`, `expected.json`, `exploit/exploit.py`,
`target/Containerfile`, optional target files) plus `content/lab/catalog.json`
(`crucible.lab-catalog/v1`) for recommended paths. Eleven labs are embedded in
`lab_content.rs`: the three live-proven pilots (reflected XSS, SQL injection,
stack overflow) and eight Tier 1 CVE labs (Log4Shell, Spring4Shell, PHP2Shell,
Vite browser-external, React2Shell, Jenkins CLI file read, Shellshock, vsftpd
backdoor). Manifests declare target kind (pinned image or local build from a
pinned base), loopback-only publish, internal network with egress deny and DNS
off, CPU/memory (no swap)/PID/nofile/tmpfs/runtime limits, attacker image and
limits, destructive class/warning, licenses and required tests T1–T7.

`lab.rs` is the rootless Podman runner. It resolves trusted `podman`, checks
architecture and 75% CPU/RAM budgets, validates explicit limit overrides
between the manifest minimum and the host budget, requires a pinned digest and
local image (`--pull=never`; `lab_image_pull` pulls only after an explicit
`confirmed: true` matching the manifest digest and records `lab_images`), and
builds local variants in a private 0600 scratch context with `--no-cache
--pull=never`. Start creates `podman network create --internal --disable-dns
--subnet 10.42.<n>.0/24` avoiding host routes, runs the target with `--cap-drop
ALL --security-opt no-new-privileges --sysctl
net.ipv4.ip_unprivileged_port_start=0` (container netns only, so low-ported
images do not need added capabilities), `--cpus`, `--memory`/`--memory-swap`
equal, `--pids-limit`, `--ulimit nofile`, a size-capped `/tmp` tmpfs and
`--publish 127.0.0.1::<port>`. It inspects the container to verify network,
caps, security options, limits, no mounts/devices and loopback-only bindings,
adds an nft guard table in the rootless netns dropping link-local egress and
any discovered gateway, and polls health (`http` or `tcp`) under one deadline;
there are no fixed sleeps. Exploits run in an ephemeral attacker container on
the same network with `--rm`, dropped caps, limits, env token/CIDR/target
IP/port and the embedded script on stdin; they never execute on the host.
`lab_target_guard` rejects public addresses, host interfaces/IPs, default
gateway, loopback and addresses outside the session subnet.

Stop stops the target and preserves state; restart starts it and verifies the
same port; reset removes containers by session label, network, volumes, nft
table, removes the published port and verifies all are gone (idempotent);
replay resets old resources, creates a new session/run id linked by
`replayed_from`, marks the old session `replayed` and keeps its transcript.
`cleanup_orphans` removes label-scoped containers/networks/volumes and marks
stale sessions reset; it runs best-effort at app start and from the Lab page.
The embedded target shell uses `TerminalManager::open_program` with `podman
exec -it <session container>`; the session keeps a bounded transcript.

Storage schema v8 adds `lab_sessions` (session/run, variant, status/result,
network/container/nft/image/subnet/target, limits/progress JSON, transcript,
result detail, reset/replay fields) and `lab_images` (image_ref, digest,
approved_at). UI is the lazy `LabPage` chunk with host/runtime summary,
recommended paths, catalog filters, destructive badges, image digest review
and pull, start vulnerable/patched, workbench actions, embedded terminal,
progress checklist, isolation report, code viewer (exploit beside
briefing/patch/detect/target), transcript and replayable session history.
Guards `check_lab_content` and `check_lab_wiring` validate content, embedding,
license policy and forbidden Safety Mode gating.

## BLE and WhisperPair

- `bluer` over BlueZ D-Bus for LE scan (`DiscoveryFilter` transport LE,
  duplicate data), adapter state, real GATT connect/read/write/subscribe and
  notification streams. A `GattTransport` trait keeps the protocol engine
  testable and transport-agnostic.
- `ble/adv.rs` parses AD structures and Fast Pair service data (`0xFE2C`):
  3-byte discoverable Model ID including high-bit IDs, versioned TLV account
  filter (show/hide), salt, battery, LE Audio Model ID/capability map/coord
  set and unknown fields; malformed input becomes a Malformed payload, never a
  panic. Bloom filter follows the Google test vectors and the membership check
  never stores the key.
- `ble/crypto.rs` implements P-256 ECDH, SHA-256 KDF to AES-128-ECB keys, KBP
  request/response (basic type `0x01` with 9-byte salt; extended type `0x02`
  with 1 or 2 addresses), passkey blocks (3-byte big-endian six-digit code,
  12-byte salt) and account-key blocks (`0x04`/`0xFF`), with strict address,
  type and curve validation and zeroizing key wrappers.
- `ble/models.rs` embeds `content/ble/fastpair_models.json` (25 keyed models
  and metadata from KU Leuven WhisperPair, CC BY 4.0) and
  `content/ble/model_ids.csv` (2,878 rows). Every public key is validated on
  curve; unknown IDs show as unknown; missing keys fail closed.
- Safety gate in `ble/mod.rs`: passive run (read model ID and DIS firmware, no
  writes) works in Safe; the active public-key KBP probe (one 80-byte request
  with flags `0x00` and ephemeral public key, decrypt/validate response,
  disconnect, no bond/account key) requires Intrusive or Destructive; the lab
  chain (same link, bond, passkey compare, one account-key write) requires
  Destructive and a single named BLE lab target with a 10-minute expiry.
  Lowering Safety Mode cancels the operation and clears the lab target.
- `ble/transport.rs` has the single write gateway (`guarded_write` +
  `LabScope`): verify scope allows only KBP; lab scope allows KBP, passkey and
  account key; no flood API exists. Writes bypassing the gateway are a guard
  failure.
- `ble/sim.rs` is a loopback TCP Fast Pair Provider simulator for tests and
  deterministic app proofs: `vulnerable`, `patched`, `write_ack_only`,
  `no_model_id`, `account_only`, `extended_response`, `requires_bond`; it
  validates KBP, rejects salt reuse, performs passkey confirmation and
  validates then discards account-key blocks. It never persists keys, and it is
  not a radio or impersonation path.
- Verdicts: `vulnerable`, `patched`, `inconclusive`, `not_applicable`,
  `evidence`, `error`, `cancelled`, `completed`. A write ACK without a
  validated response is `inconclusive`; a valid response while advertising
  pairing mode is `inconclusive` with a warning; a write rejected with an ATT
  error is `patched`.
- Account keys and session keys are generated in memory, zeroized on drop and
  never stored, logged, uploaded or placed in evidence; evidence records
  `accountKeyPersisted: false` and `noKeyMaterialRecorded: true`. Evidence has
  masked addresses and full local provider BR/EDR address as test proof; UI
  masks addresses.
- Schema v9 adds `ble_devices`, `ble_advertisements` (24 h retention, 50,000
  row cap, dedupe by payload hash and 4 dBm RSSI buckets) and `ble_runs`
  (project-scoped, 1,000 row cap). All-BLE scan requires privacy
  acknowledgement; purge deletes devices/advertisements while keeping runs.
- BLE privacy levels live in settings (`ble_privacy_level`: `a`, `b`, `c`;
  default `a`) and never persist account or session keys at any level. A/B
  allow HFP capture only for the active BLE lab target; B and C encrypt kept
  local recordings at rest (`.cruhfp`: AES-256-CTR + HMAC-SHA256 with a
  separate private 0600 recording key). C allows explicit normal-device HFP
  in Destructive mode and one explicit per-run HTTPS upload to a
  user-provided endpoint after confirmation; A/B refuse upload before any
  file or curl call. Changing privacy level or dropping Safety Mode cancels
  an active capture.
- `ble/hfp.rs` diagnoses PipeWire/WirePlumber with fixed-argv `pactl -f json`
  and a scrubbed environment plus only the resolved user `XDG_RUNTIME_DIR`.
  Verification requires a `device.api=bluez5`, `media.class=Audio/Source`,
  `bluez_input.*` node whose `api.bluez5.address` equals the target, with HFP
  profile/codec; host microphones and other devices are refused. Capture
  requires Destructive Safety Mode and a verified source, uses fixed-argv
  `pw-record` mono s16 at 8/16 kHz, caps at 60 s and 4 MiB, creates private
  0600 `create_new` files, validates/finalizes WAV, rejects silence, computes
  SHA-256, deletes unless explicitly kept, and records metadata in schema v10
  `ble_hfp_recordings` (no key columns). Schema v10 migrates v9 preserving
  rows. Recording delete removes the file and keeps the audit row.
- Real BlueZ pairing in `ble/bluez.rs` is a scoped `Agent1`: never default,
  explicit rejecting handlers for pin/passkey/authorization/service requests,
  numeric-comparison confirmation only for the validated lab target address
  and six-digit passkey, registered only during `pair()`, and aborted and
  unregistered on confirmation rejection or disconnect. `pair()` refuses an
  already-paired device before touching BlueZ pairing to avoid disturbing an
  existing host pairing. Agent policy is tested without hardware; a physical
  owned Fast Pair accessory remains a hardware residual.

## GeoMac

- Local project-scoped pins (`geomac_pins`, schema v9) with validated label,
  finite coordinates, optional normalized BSSID (stored locally, returned to
  the UI only masked), category (`lookup`, `scan`, `cracked_handshake`,
  `cracked_pixie`, `manual`, `import`), source, accuracy and notes.
- UI uses a bundled offline SVG world map (Natural Earth 110m land, public
  domain, quantised to 720x360) with no tile requests and a paired accessible
  table/list. Filters: text search, category, cracked-only.
- JSON import accepts `{schema:"crucible.geomac/v1", pins:[...]}` or a plain
  array and alternative field names (`lat`/`lng`/`lon`, `ssid`, `name`). Every
  entry is validated before any insert; duplicates are skipped; 5,000 pin cap.
- Apple WLoc: request encode and response parse are pure functions tested
  against fixtures (marker, protobuf-ish entries, MAC match, unknown/out-of-
  range coordinates skipped, truncation safe). Production transport writes the
  request to a private 0600 file and runs fixed-argv `curl --proto =https
  --tlsv1.2 ... --data-binary @file https://gs-loc.apple.com/clls/wloc`; a miss
  or error creates no pin. Only an explicit single-BSSID UI action performs a
  network lookup.
- Export KML/CSV: XML escape, CSV quoting and formula-prefix guard, UTC
  `YYYY-MM-DD HH:MM:SS` timestamps, BSSIDs masked unless the user opts in,
  private 0600 `create_new` files under `reports/geomac/`, SHA-256 and preview
  returned to UI. No upload.

## CVE pack

The pack is **declarative**: content names entrypoints, requests and matchers;
the app owns the HTTP engine. No Python, shell or arbitrary check code runs from
content. This keeps the attack surface in one reviewed Rust module and makes a
malformed pack rejectable before a socket opens.

Source layout:

```
content/cve-pack/
  pack.json                 # schema, pack version, dates, license
  entries/CVE-YYYY-NNNN.json
  fixtures/<id>/{vulnerable,patched,ambiguous}.json
  index.json                # generated by scripts/build_cve_pack.py
```

`index.json` is the only file embedded in the app
(`include_str!`). The builder validates every source entry, sorts by
`rankScore`, hashes the canonical entry array and writes the index atomically.
`scripts/build_cve_pack.py --check` fails when an entry or the index is stale.
The embedded pack is build-trusted. A downloaded pack is not accepted in M2B;
signature, digest and explicit-update verification are required before any
update channel ships.

An entry has metadata (`id`, title, severity, CVSS, KEV, published, module,
device class, affected, market, evidence, remediation, false-positive control,
patched control, references) and one to four variants. A variant has:

```json
{
  "id": "device-info-read",
  "mode": "safe",
  "kind": "http-baseline-diff",
  "timeoutMs": 5000,
  "maxRequests": 2,
  "warning": null,
  "description": "One baseline and one probe.",
  "notSent": ["No POST, login or configuration change"],
  "probe": {
    "baseline": {"method": "GET", "path": "/...", "headers": []},
    "baselineExpect": {"status": [401], "headersAny": ["app-webs"]},
    "request": {"method": "GET", "path": "/...", "headers": []},
    "expect": {"status": [200], "contentTypeAny": ["xml"], "bodyAll": ["<deviceinfo>"]},
    "negative": {"status": [401, 403]}
  }
}
```

Rules enforced by the loader and the build guard:

- `GET` only, exactly two requests (a product baseline and one probe), no
  request body, no redirects, no userinfo, no hostnames or DNS. Targets are IPv4
  literals with an optional port.
- Paths start with `/`, contain printable ASCII only, reject CR/LF/NUL and known
  state-changing or exploit endpoints in both raw and percent-decoded form.
  Headers are validated; `Host`,
  `Connection`, `Content-Length`, `Transfer-Encoding`, `Upgrade` and similar
  engine-owned headers are rejected.
- A response body is never stored or returned. A response shorter than its
  declared Content-Length or chunked terminator is rejected as unknown; chunked
  bodies are decoded before matching. Evidence stores statuses, the probe content
  type, a SHA-256, the byte count, matcher labels and timing.
- `safe` requires the baseline to identify the product and its protected state,
  then the probe to match the documented fixed behavior. A timeout, WAF,
  catch-all page, malformed response or baseline mismatch is `unknown`, never
  `safe`. A baseline that already matches the vulnerable behavior is `unknown`.
- `destructive` requires a warning; `intrusive` and `destructive` are refused
  above the current Safety Mode before a socket opens. The live mode is checked
  again before the probe; lowering it returns `skipped/mode_changed`. The pack command filters
  entries and variants by mode; an entry with no visible variant is absent, not
  disabled.
- All entries have vulnerable, patched and ambiguous fixtures. The real engine
  is tested against each fixture; CI never scans a network.

Command surface:

```ts
cve_pack(): Promise<CvePackView>
cve_run(entryId, variantId, target): Promise<CveRunRecord>
cve_runs(limit?): Promise<CveRunRecord[]>
```

`cve_runs` is local history, capped at 500 rows. Each row stores the entry,
variant, target, modes, result, confidence, reason code, redacted evidence and
project. The UI shows the pack, filters, variant details, a target form, the
latest result and recent checks. References are inert text.

M2B ships HTTP only. HTTPS, SMB, RDP, ONVIF, RTSP, WiFi, BLE and MSF probes are
later modules; they reuse this loader and result contract rather than inventing
a second content format.

## Home audit

The Home Network Audit is a project-scoped preset, not a fourth Safety Mode. The
audit level is `safe`, `intrusive` or `destructive` and is capped by the global
Safety Mode. Safe and Intrusive are shipped; Destructive is refused until
reviewed spare-device content exists. The attestation is one per audit (a retest
is a new audit with its own attestation) and unlocks nothing.

One Rust module owns scope. `audit_scope` reports up interfaces with an RFC1918
`/24`–`/32` IPv4 address and the default gateway; `audit_start`, `audit_scan` and
`audit_retest` re-resolve the subnet from the live host. The API never accepts a
user-supplied interface, host list or gateway. Loopback, public, CGNAT,
link-local, multicast, tunnel/VPN and virtual interfaces are rejected, the
gateway must be a usable host inside the subnet, and a wider subnet is refused.
Every target is checked against the resolved `AuditScope` before a socket opens.
`proofs/AuditModel.lean` models the scope and state policy and
`src-tauri/tests/audit_model.rs` compares 780 truth-table lines against the Rust
functions.

The pipeline is explicit: discovery (`nmap -sn -n`, ARP/neighbour, gateway, self
and one bounded mDNS query), dedupe by non-randomized MAC then IP, a review step
where unknown devices stay passive, bounded fingerprints (HTTP GET `/`, TLS
certificate subject/issuer through `openssl s_client` on 443/8443 when reachable,
RTSP `OPTIONS`, one SSDP `M-SEARCH` plus in-scope UPnP description, ONVIF
WS-Discovery plus one `GetDeviceInformation`, SMB2/SMB1 negotiate, optional Nmap
`smb-os-discovery`, TCP 23/443/445/554/8000/8080/8443/8554), and curated checks
whose device class and `audit.fingerprintAny` match the observation. The variant
policy requires audit level, live global Safety Mode and per-device intrusive
opt-in before an intrusive variant is selected; checks run one host at a time at
Intrusive. The existing CVE engine supplies baseline + probe, no redirects, no
body storage, the live Safety Mode recheck and a cancellation hook. Findings are
created only for confirmed vulnerable behaviour or a direct config observation
(Telnet, UPnP WAN mapping, plaintext HTTP, self-signed TLS, anonymous RTSP
metadata, anonymous ONVIF information, SMBv1). A timeout or ambiguous banner is
a check result, never a finding.

Scan stages run under `ip monitor link route`; a carrier or default-route change
sets the shared cancellation flag, stops new requests, keeps completed batches
and marks the audit `aborted-link-lost`, never resuming automatically. Each
stage is also recorded as a `crucible-audit` job with `audit_id` and
`audit_stage` and private output files.

Schema v4 adds `audits.retest_of`, `jobs.audit_id`/`audit_stage` and
`audits`, `audit_devices`, `audit_observations`, `audit_checks`,
`audit_findings`, `audit_events` with cascading delete and a unique finding source
key. A retest creates a linked audit in Review with the earlier selection copied
by stable identity; after a completed scan, reproduced findings stay open in the
earlier audit and missing findings become `resolved`, while new findings carry
`retest_of`. Search indexes `audit`, `device` and `finding` documents (display
name, vendor, model, class, CVE, title, remediation; never MAC, OUI or serial)
and deleting an audit removes its documents. Reports are Markdown or JSON,
generated under the private reports directory with `create_new` and `0600`. The
share export omits MAC, OUI, hostname, UPnP friendly names, ONVIF serials,
certificate subjects/issuers, ONVIF scopes and SMB computer/workgroup names at
build time; the local report keeps them. No audit data is uploaded.

## Arsenal

Curated templates live in `content/arsenal/*.json` with schema
`crucible.arsenal/v1` and are embedded in `arsenal_templates.rs`: `id`, `name`,
`description`, `command`, `args`, `variables`, `requires`, `risk`, `timeoutMs`,
`references`, `mode: safe|intrusive|destructive`, optional `warning`.
Supported variables are `{IP}`, `{PORT}`, `{MAC}`, `{GW}`, `{MASK}`, `{USER}`;
each value is validated by type and substituted into one argv element, never
into a shell string. Preview resolves the plan; running requires `confirmed:
true` and re-reads the global Safety Mode; every run records an
`arsenal_runs` row (schema v6) linked to its job and log. SearchSploit imports
stay metadata-only in `arsenal.json`.

## Project reports

`report_build` gathers stored project jobs (log SHA-256 and byte size), CVE
runs, audits and findings, handshakes, wordlists metadata and Arsenal runs into
Markdown or JSON under the private reports directory as exclusive 0600 files.
Redaction on removes handshake names/SSIDs/BSSIDs/passphrases and secret argv
values (Hydra `-p`, token/password flags) and scrubs those secret strings from
the rendered output; local unredacted reports keep stored evidence. Reports
never run tools or upload data.

## Storage

```
~/.config/crucible/settings.json
~/.local/share/crucible/
  captured/  hs/  reports/  wordlists/  ble/  tools/  venv/
  payloads/  msf/modules/  msf/lab/  lab/build/  geomac/requests/
  reports/geomac/  arsenal.json  captures.sqlite  toolchain.json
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
