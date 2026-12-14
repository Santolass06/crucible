# Urban Hack Sentinel — reuse analysis for Crucible

**Source:** `/tmp/opencode/urban-hack-sentinel`, branch `main`, commit `d3d1db8`
(2026-08-11), MIT declared. 32,499 lines of Python under `src/`, 4,275 lines
under `tests/`, 31 test files, 218 distinct `test_*` function names.

**Method:** static reading only. No tests, services, containers, radios, or
exploits were run. Line references are to the analysed tree and should be
re-checked against the commit if the tree moves. Citation paths are relative to
`src/urban_hs/` for `core/`, `modules/`, `hal/`, `cli/` and `ui/`; `tests/`,
`docs/` and root files (`README.md`, `pyproject.toml`) are repository-root
relative.

**Verdict in one paragraph.** Urban is a real learning codebase, not a mock:
the event envelope, default-deny `SessionScope`, capability/remediation report,
SQLite schema, and several parsers are substantial work. But the headline
product is substantially aspirational. The Metasploit RPC client cannot
authenticate, the full WhisperPair chain can never pass its second step, most
of the module registry has no consumer, the job endpoints never report a job,
the web/TUI attack paths are mostly denied by a scope the UI cannot open (or
bypass it entirely through `attack-all`), and several CVE tests are hard-coded
success. Reuse the **contracts, test patterns and domain knowledge**; do not
reuse the execution engine, the API, the plugin manager, the chroot stack, or
the BLE/HID exploit code. Crucible's Rust runner, root helper, network
namespace and Safety Mode are already the better answers to Urban's core
problems.

---

## 1. What is actually there

Urban presents itself as a production-ish "v3" framework: FastAPI control
plane, Textual TUI, Typer CLI, SQLite/Redis, plugin system, HAL, scheduler,
Prometheus, Docker multi-arch, systemd. The code is best understood as three
layers of maturity:

| Layer | Examples | State |
|---|---|---|
| Genuinely implemented, useful as design reference | `core/session_scope.py`, `core/event_bus.py` envelope, `core/storage.py` schema, `core/hardware_compatibility.py` report, `modules/wifi/attacks/{wpa,wps,deauth}.py` command wrappers, `modules/network/scanner.py`, Fast Pair advertisement parser, `core/forensics.py` hash/index shape | Non-trivial, readable, mostly original |
| Partial / fragile / environment-dependent | WiFi scan manager, GPS/GeoMapper, nmap/nuclei parsing, reporting, evidence sealing, MAC changer, camera enumeration, MQTT discovery | Works in parts; many unverified assumptions |
| Stub, duplicated, or broken at the first real call | Metasploit RPC, full WhisperPair chain, BT HID, HFP module, plugin manager in practice, scheduler, health/Prometheus, resource pool, attack-all safety, job status, WPA3/FT/Kr00k/SSID-confusion "attacks" | Do not treat as a working reference |

The project's own archived audit is candid about some of this: it reports
~74% sprint completion, 29 active bugs, identity-less JWT minting, plaintext
credentials, and CI ignoring BLE/E2E tests (`docs/archive/SECURITY_REPORT_2026-06.md`,
`docs/archive/AUDIT.md`). Those documents are useful corroboration but were not
taken as proof; every claim below was checked against the source.

Two documentation facts matter for reuse:

- The README badge advertises "203 tests passed" (`README.md:6,143`), while CI
  explicitly ignores `test_ble_module.py` and `test_e2e.py`
  (`.github/workflows/ci.yml:39`). The archived correction note records three
  pre-existing test failures and ~4,650 ruff findings at its baseline
  (`docs/archive/CORRECAO_SESSIONSCOPE_2026-07-01.md:24-38`).
- `docs/API.md:56` still says "Currently the API is unauthenticated" although a
  JWT layer exists. The API docs and the code disagree on port (8000 vs 8080),
  status codes (202 vs 200), and endpoints. Documentation drift is a recurring
  pattern, not an isolated slip.

Consequence: **do not use README/MASTER_PLAN claims as an inventory of working
features.** Use the source, and prefer the pure modules that can be tested
without hardware.

---

## 2. Architecture

### 2.1 Event bus

**Shape.** `Event` carries `type`, `payload`, naive-UTC `timestamp`,
`correlation_id`, `source`, `priority`, `metadata` (`core/event_bus.py:32-45`).
`EventBus` has an `asyncio.Queue` (default 10,000), four worker tasks, typed
subscriptions, a `WeakSet` of handlers, an in-memory dead-letter queue, and
counters (`core/event_bus.py:89-111`). Handlers declare `event_types`; `"*"` is
a wildcard (`core/event_bus.py:201-215`).

**Good ideas.** A typed envelope with correlation ID is the right primitive.
The DLQ captures handler exceptions instead of killing a worker
(`core/event_bus.py:217-229`). `publish()` returns `False` on backpressure
rather than blocking (`core/event_bus.py:153-175`). Graceful stop drains the
queue under a timeout and then cancels workers (`core/event_bus.py:123-138`).
Weak references prevent a forgotten subscriber from leaking.

**Defects that must not be copied:**

- **Priority is decorative.** `Event.__lt__` exists (`:44-45`) but the queue is
  `asyncio.Queue`, not a priority queue (`:105`). Delivery is FIFO. Any design
  that relies on `EventPriority` is wrong.
- **No per-key ordering.** Four workers dispatch the same event type
  concurrently. Start/progress/finish for one job can arrive out of order. For
  a security tool this is a correctness bug, not a cosmetic one.
- **No durability, no replay, no acknowledgement.** A process crash loses
  queued events; the DLQ is memory-only and never exposed through the API.
  `get_stats()["dlq_size"]` returns the configured maximum, not the current
  size (`:236`).
- **Backpressure is mostly ignored.** Many callers use `await bus.publish(...)`
  and discard the boolean. When the bus is not running, events are dropped with
  a warning (`:165-167`).
- **WeakSet subscriber trap.** The API lifespan and TUI keep strong references
  deliberately (`ui/api/main.py:46-53`, `ui/tui/app.py:182-186`), but the
  WebSocket router does not (`ui/api/routers/events.py:93`), so its handler is
  collectable as soon as the call returns. The comment in the TUI proves the
  authors knew about the trap and fixed it in only two of three places.
- Timestamps are naive `datetime.utcnow()` (`:38`), while API code uses aware
  UTC. Mixing them will break ordering and serialisation later.

**Verdict for Crucible:** keep the envelope and the explicit denial/error
events; replace the bus with a persisted job store plus Tauri events. The store
is the source of truth; the event stream is a notification channel. Use a
monotonic `seq` per job, one terminal event, and no priority field unless a
priority queue actually exists.

### 2.2 Plugin manager

`UrbanPlugin` is a clean lifecycle ABC (`initialize/start/stop/cleanup`,
`get_health`, `emit_event`, `get_service`) with metadata, dependencies,
`provides`, `requires`, and config schema (`core/plugins.py:54-202`). The
manager discovers entry points, loads classes, topologically sorts dependencies,
enables/disables, and claims hot reload (`core/plugins.py:204-646`).

In practice it is **dead code**:

- No `[project.entry-points."urban_hs.plugins"]` exists in `pyproject.toml`, so
  discovery finds nothing. The archived audit flags this explicitly.
- The only test injects a class into the private `_plugin_classes` map and calls
  `load_plugin` directly (`tests/test_plugin_manager.py:19-28`). Entry-point
  discovery and dependency ordering are untested.
- `reload_plugin` saves `plugin.module_ref`, but `load_plugin` never sets it
  (`core/plugins.py:469-475, 559-595`), so the module reload branch is dead.
- The core WiFi/BLE modules do **not** subclass `UrbanPlugin`; they are ad-hoc
  classes wired in the API lifespan. The docs' claim that "every capability is a
  plugin" is false.
- Most importantly, this is **arbitrary third-party code executing in the
  backend process with full ambient privileges**. There is no sandbox, no
  signature, no capability declaration enforcement, and no process boundary.

**Verdict:** do not port an in-process Python plugin loader. For Crucible, a
content-pack manifest (signed, declarative, allowlisted entrypoints) is the
right extension model. If executable plugins are ever needed, run them out of
process under the helper with an argv allowlist.

### 2.3 HAL

`hal/wifi` defines `WiFiBackend` (`scan/set_channel/set_mode/name`),
`_IWBackend`, `_ScapyBackend`, `InterfaceCapabilities`, a capability probe, and
a factory (`hal/wifi/__init__.py`). `hal/ble` has bleak and BlueZ D-Bus
backends, with a factory that chooses BlueZ if `dbus_fast` imports
(`hal/ble/__init__.py:186-198`).

Problems:

- **The WiFi factory mutates hardware at construction.** `create_wifi_backend`
  calls `backend.set_mode("monitor")` and, if it succeeds, returns the backend
  with the interface left in monitor mode; there is no restore
  (`hal/wifi/__init__.py:199-211`). Selecting a backend is not a side-effect-free
  operation. On a laptop this can drop connectivity. The git history contains
  "fix: opening the TUI no longer drops internet", but the HAL factory still has
  the behaviour.
- **HAL still imports Modules.** The comment claims dependency inversion was
  eliminated, but `hal/wifi/__init__.py:9` imports `NetworkInfo` from
  `modules.wifi.scanner`. Only the shared BLE types were moved.
- **Capability probe is wrong.** `detect_interface_capabilities` reads
  `iw phy` globally, not the phy bound to the interface, and treats the presence
  of `"AP"` in the output as proof of packet injection
  (`hal/wifi/__init__.py:158-193`). AP mode is not injection. Bands fall back to
  `["2.4GHz"]` whenever no marker matches, so "unknown" becomes a false claim.
- **Backend choice is by import, not by probe.** `create_ble_backend` returns
  BlueZ if `dbus_fast` is installed; it does not check that the system bus or
  adapter works. The failure appears later, in the first scan.
- Fixed `asyncio.sleep(duration)` scans are used for BLE (`hal/ble/__init__.py:62-69,
  128-156`), which violates Crucible's "no fixed waits" rule and makes
  cancellation sluggish.

**Verdict:** keep the idea of a backend trait and a per-interface capability
object. Do not keep a factory that changes hardware state. In Crucible the
netns supervisor owns mode changes; the HAL must be a read-only probe plus an
explicit `enter_monitor` action that is paired with a restore guard.

### 2.4 Process manager

`ProcessManager` is one of the better pieces: argv-only execution
(`shlex.split` for strings), streaming readers, max output, duration timeout,
process-group start, escalating SIGTERM→SIGKILL, child-tree walk with `pgrep`,
and an active-process registry (`core/process_mgr.py:135-385, 536-637`). For a
Python project this is above average.

But the chroot/security integration is unsafe:

- **Seccomp and capabilities are applied in the parent.** `_execute` calls
  `_apply_module_hardening(ctx)` before `create_subprocess_exec`
  (`core/process_mgr.py:287`); that method loads a seccomp filter and applies a
  capability set in the current process (`:426-464`). A seccomp filter cannot be
  unloaded. If this path is ever used with `module_name`, the whole application
  is confined, not the child.
- **`nsexec` is not a util-linux tool.** `_build_chroot_command` emits
  `nsexec --user 0 --group 0 ...`, which is not a standard interface
  (`:387-424`). `RootlessChroot` uses `unshare` with `--map-root-user` twice
  (`core/security.py:360-374`), which is at best redundant.
- **Chroot mode mutates the host and often does not chroot.** When any bind
  source exists, `_build_chroot_cmd` builds a shell string of `mount --bind`
  commands and returns `["sh", "-c", ...]` **without** prefixing `chroot`
  (`core/chroot_process.py:117-134`). With no binds it runs `chroot`. So the
  same mode either changes host mounts and runs on the host, or isolates; the
  branch decides. `nsenter` mode targets PID 1 (`:114`), i.e. the host's
  namespaces, not a chroot init.
- Shell strings reappear here (`:133`), and environment values are interpolated
  unquoted (`:150-155`).

**Verdict:** keep the argv/stream/timeout/tree-kill discipline (Crucible's Rust
runner already has it); reject the chroot and process-hardening code outright.
Crucible's helper is the correct privilege boundary.

### 2.5 Scheduler

The scheduler has a good trigger vocabulary (interval, cron, once, startup,
shutdown), retry policy, job groups, semaphore-bounded concurrency, and a
30-second shutdown drain (`core/scheduler.py:33-142, 257-565`). It is **never
instantiated outside its own module and export list** — `grep` finds no
`Scheduler(` in product code. The docstring claims persistence and a Redis
backend; neither exists. `_execute_job` can run the same job twice: the loop
creates a task when `should_run()` is true, and two tasks can pass the check
before either calls `mark_running()` inside the semaphore
(`core/scheduler.py:505-511`). There is no catch-up policy after downtime.

**Verdict:** defer. Crucible does not need an in-app cron. If maintenance jobs
are needed, implement a small persisted job queue with unique keys and an
explicit "missed run" policy.

### 2.6 Concurrency and resources

`ResourcePool` is a priority-aware semaphore with wait timeouts and utilisation
stats for radio/chroot/GPU/CPU (`core/concurrency.py:95-283`). The intent is
right for a tool with one radio.

The implementation has a real leak: when a queued request is granted,
`_grant_next` stores the **request id** as the holder, not the caller's
`holder_id` (`core/concurrency.py:232`). The later `release(resource,
holder_id)` cannot find the holder and logs "Attempted to release unheld
resource" (`:195-202`), so the slot stays occupied. `ResourcePool` is also
never used by any module, so there is no radio lock in practice: the TUI/API can
start two plugins, two scanners, and an attack-all on the same interface.

`acquire_multiple` sorts resources by enum name to avoid lock-order deadlock
(`:327-353`), and has a focused test (`tests/test_concurrency_ordering.py`).
That is a good pattern, but the test stubs the pool and does not exercise the
holder bug.

**Verdict:** the *idea* of a single-owner radio lock is worth adopting. Rebuild
it in Rust (`tokio::sync::Mutex` per adapter) and test acquire/release with
concurrent tasks and cancellation.

### 2.7 Storage, config, logging, health, metrics

**Storage.** SQLite via `aiosqlite`, WAL, busy timeout, a five-connection
pool, `schema_version`, and a broad schema for devices, WiFi, handshakes, BLE,
cameras, hosts, vulnerabilities, credentials, sessions, and artifacts
(`core/storage.py:29-205, 220-348`). Upserts are straightforward.

Defects:

- **No `PRAGMA foreign_keys=ON`.** The schema declares `ON DELETE CASCADE`
  (`:55, 89, 117, 136, 148, 169, 194`), but SQLite ignores foreign keys unless
  enabled per connection. Deleting a device leaves orphans.
- **Plaintext credentials in SQLite** (`credentials.password`, handshake
  `password`, `:71-83, 167-178`). No encryption-at-rest path.
- **`log_jsonl` imports `aiofiles`, which is not a dependency**
  (`core/storage.py:767`; `pyproject.toml` has no `aiofiles`). Every audit-log
  write raises `ModuleNotFoundError`; `attacks.py:_audit_log` catches and
  downgrades to a warning (`ui/api/routers/attacks.py:265-283`). The audit trail
  is therefore silently absent.
- **The API/TUI never initialise storage.** `get_storage()` lazily constructs
  `Storage()` but does not call `initialize()` (`core/storage.py:976-981`);
  `Storage._get_conn` then awaits `self._pool.get()` on an empty queue forever
  (`:307-314`). The API lifespan starts only the event bus
  (`ui/api/main.py:41-76`); the TUI bootstrap likewise. Any scan that reaches
  `_save_networks` hangs, and `attack_all` merely times out its 15-second
  `list_devices` call (`modules/urban_hack.py:528-536`). When those paths run,
  this is one of the most damaging architectural bugs in the project.
- `SCHEMA_VERSION` is 1 and `_migrate` simply runs the full schema; there is no
  migration ladder (`:29, 281-305`).

**Config.** Pydantic Settings with nested sub-configs and env/dotenv support
(`core/config.py:22-262`). It looks polished but:

- **`--config` does not parse the file.** `init_config` stores the path in
  `URBAN_HS_CONFIG_FILE` and constructs `Config(config_file=...)`
  (`:288-306`). `Config` has no YAML/TOML source; `config_file` is only a field
  (`:253`). The hot-reload watcher re-reads the same env-backed settings
  (`:309-337`). The advertised "YAML/TOML/ENV sources" (`:4`) is false.
- Secrets: `MetasploitConfig.rpc_pass` and `APIConfig.jwt_secret` validators skip
  keyring and generate values (`:81-87, 217-225`). The generated JWT secret is
  **not used** by `ui/api/auth.py`, which reads its own file
  (`ui/api/auth.py:22-51`). Two secret systems, one dead.
- Defaults are root-owned paths (`/var/lib/urban-hs`, `/etc/urban-hs`), which is
  why the project's own test notes fail on an unprivileged machine
  (`docs/archive/CORRECAO_SESSIONSCOPE_2026-07-01.md:28-32`).

**Logging.** Structlog processors, correlation ID contextvar, JSONL file per
module (`core/logger.py:51-135`). `console_format="rich"` is ignored; both
branches append a JSON renderer (`:118-123`). File handles are never closed or
rotated; `file_rotation`/`file_retention` config fields (`config.py:189-195`)
are unused. There is no secret redaction. A credential or PSK passed into a log
event is written verbatim.

**Health/metrics.** `HealthChecker` has real checks (disk, memory, CPU, systemd,
paths), Prometheus counters and a `/healthz`/`/readyz` ASGI middleware
(`core/health.py:77-598`). None of it is mounted: `api/main.py` registers a
one-line `/healthz` (`:147-149`), and `HealthCheckMiddleware` is never added.
`Dockerfile`'s HEALTHCHECK calls `hc.check()`, which does not exist
(`docker/Dockerfile:98-99`), so the container is permanently unhealthy. The
`system_status` endpoint reports `uptime_sec = time.monotonic()`, not process
uptime, and always says `"healthy"` (`ui/api/routers/system.py:38-60`).

**Offloading/memory.** `HashtopolisClient` uploads `.22000` hashes to a remote
server whose config fields do not exist, so it always defaults to
`localhost` with an empty token (`core/offloading.py:30-55`). It is both dead
and contrary to Crucible's "nothing is uploaded" rule. `PCAPStreamingParser` is
explicitly a placeholder (`core/memory.py:152-195`); the memory profiler is a
thin psutil/tracemalloc wrapper, not a product feature.

### 2.8 API layer

FastAPI with CORS, security headers, an IP allowlist, slowapi per-route limits,
an in-memory per-IP bucket, and a WebSocket event stream
(`ui/api/main.py`, `middleware.py`, `rate_limit.py`). The middleware order and
header baseline are reasonable starting points.

But the control plane does not do what its shape promises:

- **Authentication is theatre.** `POST /api/v1/auth/token` takes no credentials;
  unless `api.bootstrap_token` is set, it mints a full-access JWT for the fixed
  subject `"api-user"` (`ui/api/main.py:132-143`). The default bootstrap token
  is empty (`config.py:208`), so any local process that can reach the port gets
  a token. There is no identity, role, revocation, audience, or issuer. The
  token is accepted from a query parameter on the WebSocket
  (`ui/api/routers/events.py:71-89`), where it lands in proxy logs.
- **Job endpoints are fake.** `POST /wifi/scan` returns a `job_id`, then mutates
  a local dict in a detached task after the response has already been sent
  (`ui/api/routers/wifi.py:61-131`). `GET /wifi/jobs/{id}` always returns
  `"unknown"` (`:134-136`); the network router does the same
  (`ui/api/routers/network.py:103-105`). There is no job table and no way to
  cancel or query a job.
- **The inventory lies.** `list_modules()` returns 14 names
  (`modules/__init__.py:26-42`), but only `wifi` and `ble` have live event
  handlers. `CameraModule`, `MetasploitModule`, `HIDModule`, `MQTTModule`,
  `ReportingModule`, `CredentialModule`, `ExploitModule`,
  `SSIDConfusionModule`, `ESP32Module`, and `BTHIDModule` do not exist as
  classes; `network` exists but has no `network.attack_request` consumer;
  `urban_hack` listens for `urban_hack.attack_all_request`, not
  `urban_hack.attack_request`. Twelve of fourteen inventory entries either fail
  to resolve or dispatch into the void.
- **The REST target contract does not match the handlers.** The router derives
  `target` from `params["target"]` or `params["interface"]`
  (`ui/api/routers/attacks.py:139-142`); the WiFi handler reads `payload["bssid"]`
  (`modules/wifi/plugin.py:449-455`). A client that follows the handler
  contract and sends `bssid` is denied because `target` is `""`. The test suite
  hides this by posting `"target": "*"` and an open wildcard scope
  (`tests/test_attacks_execute.py:194-214`).
- **`attack-all` is a scope bypass and an active-attack bypass** (see §3).
- CORS allows credentials from a configured origin and the default host is
  `127.0.0.1` (`config.py:199, 209`), which is good. But there is no startup
  refusal to bind a non-loopback address, and the Docker compose puts the
  service on `network_mode: host` with `SYS_ADMIN`, USB devices and a published
  Redis/Grafana (`docker/docker-compose.yml:1-120`). The compose file also
  references `prometheus.yml`, `grafana/provisioning`, and `nginx/` that do not
  exist in `docker/`.

**Verdict:** Crucible has no HTTP control plane and should keep it that way for
the desktop app. If a headless/agent mode is added later, it needs a real
credential (token from the OS keyring, scoped per client), no query-string
secrets, a persisted job store, and a bind guard. Do not copy this API design.

---

## 3. Safety and scope

### 3.1 `SessionScope`: the best contract in the project

`SessionScope` is a small, dependency-free dataclass with three rules
(`core/session_scope.py:21-89`):

1. `allow_active` is a master switch; `False` denies everything.
2. An empty `allowed_targets` denies everything.
3. An empty `allowed_categories` denies everything.
4. Both the target and the category must be explicitly allowed.

`validate()` raises `PermissionError` with a human-readable reason. A
process-wide singleton (`get_active_scope`/`set_active_scope`) is shared by the
REST path and the event handlers (`:92-114`). The default is closed
(`SessionScope()`), which is the correct fail-safe.

This is genuinely good. The unit tests are pure and exhaustive: defaults,
empty sets, inactive master switch, target-only, category-only, both, wrong
category with valid target, SSID-as-target, and every `validate()` message
(`tests/test_session_scope.py`). The guard tests add **positive controls**: a
closed scope must not execute, and an open scope must execute, so a test cannot
pass merely because of an unrelated early return
(`tests/test_session_scope_guard.py:1-17`). That pattern is worth adopting
verbatim in Crucible's test style.

### 3.2 Where the scope is and is not enforced

Live checks exist at seven points:

- REST execute (`ui/api/routers/attacks.py:142`).
- WiFi event handler (`modules/wifi/plugin.py:462`).
- Urban-hack WiFi handler (`modules/urban_hack.py:717`).
- Urban-hack BLE test/exploit (`modules/urban_hack.py:833, 879`).
- BLE plugin test/exploit (`modules/ble/plugin.py:232, 279`).
- Standalone `bt_hid_attack()` (`modules/bt_hid.py:824`).

Missing or broken:

- **`attack_all` has no scope check.** It enumerates every stored AP/device and
  schedules handshake, PMKID, WPS Pixie, WPS PIN, and optionally deauth against
  each (`modules/urban_hack.py:510-598`). It is called directly by the TUI
  (`ui/tui/app.py:661-681`), by the CLI (`cli/main.py:359-390`), and by the REST
  endpoint (`ui/api/routers/attacks.py:175-196`). The REST endpoint can flip
  `wifi_enable_active_attacks` to `True` on the live plugin instance
  (`attacks.py:188-191`), and the event handler can flip it from a payload
  (`urban_hack.py:660-670`). A single authenticated request can therefore turn
  a passive deployment into a mass active attack.
- **Handshake, PMKID, WPS Pixie and WPS PIN are not gated by
  `enable_active_attacks`.** Only deauth, Kr00k and WPA3 downgrade check the
  flag (`modules/wifi/plugin.py:335-336, 357-358, 378-379`); the other
  `execute_*` methods have no check (`:273-324`). Handshake sends deauth frames
  internally (`attacks/wpa.py:77-91`), so "active attacks disabled" is false.
  `attack_all` schedules those four unconditionally and only gates deauth
  (`urban_hack.py:553-572`). The unit test calls them "passive WiFi variants"
  (`tests/test_stub_implementations.py:210-212`), which is the same
  misunderstanding encoded as a test.
- **Network scans, camera enumeration, MQTT, FragAttacks, SSID confusion, the
  exploit runner, and MSF are not scope-gated.** `POST /network/scan` accepts
  any target and calls nmap (`ui/api/routers/network.py:24-100`). The exploit
  runner downloads and executes SearchSploit code (`modules/exploit/runner.py:473-586`).
  `SSIDConfusionDetector.run_evil_twin_attack` starts hostapd with no scope
  check (`modules/ssid_confusion.py:298-398`).
- **The TUI has no scope UI.** The default scope is closed; the TUI never calls
  `set_active_scope`; so every TUI attack button except `attack-all` is denied.
  The TUI smoke test actually asserts `wifi.attack_denied`
  (`tests/test_tui_phase10.py:50-58`). This is the worst of both worlds: the
  safety mechanism is real, the only usable path is the unsafe one.
- **CLI has no scope setup.** `urban-hs attack-all` creates a fresh
  `UrbanHackPlugin`, optionally sets `wifi_enable_active_attacks`, and fans out
  (`cli/main.py:359-390`). There is no target list and no scope.
- **Category/target normalization is absent.** Matching is exact string
  equality. Scanner BSSIDs are lowercase (`modules/wifi/scanner.py:147`), while
  a user is likely to enter uppercase; the result is a denial, which is safe but
  confusing. SSIDs are accepted as targets in the tests but no WiFi handler ever
  validates an SSID. CIDR membership is not supported; `10.0.0.0/24` does not
  allow `10.0.0.5`.

### 3.3 Active/inactive and legal gates

`WiFiConfig.enable_active_attacks` defaults `False`; `legal_warning_shown`
defaults `False` (`core/config.py:33-34`). The only place both are required is
the REST exploit path (`ui/api/routers/attacks.py:199-223`); the CLI and TUI do
not set or check `legal_warning_shown`. `UrbanHackConfig.dry_run` and
`Config.dry_run` exist but are never read (`config.py:252`,
`modules/urban_hack.py:107`). The API's `dry_run` returns a success event and a
job id without executing anything (`attacks.py:128-133`); it does not produce a
plan, resolve a target, or show what would run. That is "fake success", not a
dry run.

### 3.4 Rate limits

There are two layers: slowapi per-route limits (`10/minute` attack execute,
`2/minute` attack-all, `10/minute` scans) and a global per-IP token bucket
(`ui/api/middleware.py:56-77`). Both are in-memory and per-process; neither
scales across workers. More importantly, the unit of rate limiting is the HTTP
request, not the attack: one `attack-all` request can launch hundreds of
attacks. There is no per-target, per-tool, or per-radio limit. MQTT brute force
sleeps two seconds between attempts but has no lockout detection
(`modules/mqtt.py:410-446`); WPS PIN tries a short list with no lock awareness
(`modules/wifi/attacks/wps.py:177-221`).

### 3.5 Authentication and API exposure

Covered in §2.8. The summary for Crucible:

- Default bind is loopback, which is correct (`config.py:199`).
- Default auth is effectively open (`bootstrap_token=""`), which is not.
- JWT secret handling is split and one copy is dead.
- The WebSocket accepts a query token.
- The web UI stores the token in `localStorage` and auto-mints it
  (`ui/web/index.html:191-212, 388`).
- Docker compose runs host networking with `SYS_ADMIN`, USB passthrough,
  privileged gpsd, published Redis and default Grafana admin
  (`docker/docker-compose.yml`). That is a lab/demo deployment, not a hardened
  one.

### 3.6 Target guard and shell calls

Positive: most subprocess calls use `create_subprocess_exec` with an argv list.
Nmap target validation rejects shell metacharacters (`modules/network/scanner.py:56-74`),
and the tests check it (`tests/test_network_module.py:72-79`). SearchSploit IDs
are numeric-only (`modules/network/__init__.py:567-572`).

Negative:

- The TUI terminal uses `create_subprocess_shell` (`ui/tui/app.py:1262-1270`),
  so it is an arbitrary local shell. That is a product decision, but it must be
  an explicit, audited surface, not a hidden tab.
- `ChrootProcessManager` builds `sh -c` strings and interpolates env values
  (`core/chroot_process.py:120-155`).
- `MetasploitConsole` writes resource scripts with `set <option> <value>` lines;
  `run_exploit` checks newlines in `options` but **not** in `payload_options`
  (`modules/metasploit/console.py:220-233`). A newline in a payload option
  injects an arbitrary msfconsole command. `template_exploit_chain` inserts
  `target` into the script without sanitisation (`:327-347`). The API can reach
  this path with attacker-controlled params.
- `SearchSploitIntegration.get_exploit` copies an exploit and `ExploitRunner`
  runs it with `python3/ruby/perl/bash/php` in the artifacts directory, with
  `options` promoted to environment variables (`modules/exploit/runner.py:507-554`).
  There is no chroot (the `local` path builds a new `ChrootProcessManager` but
  the SearchSploit path does not), no seccomp, no network isolation, and no
  signature on the downloaded exploit. This is remote-code-execution-by-design
  against the operator's own machine.

### 3.7 MAC anonymisation

`core/mac_anonymiser.py` uses a keyed BLAKE2b digest to produce stable
pseudonyms and recurses through dicts/lists (`:27-83`). The primitive is right;
the key management is not:

- The key is a module constant `b"urban-hs-mac:v1"` (`:33`). Every install
  produces the same pseudonym for the same MAC, so the "anonymised" data is
  linkable across sessions, datasets, and users. The comment says it should
  rotate per session/day; nothing does.
- Bare 12-hex MACs are detected by `_HEX8_RE` but only colon-form MACs are
  substituted (`:80-82`); a bare MAC passes through unchanged.
- The full MAC is hashed, so OUI/vendor analysis is lost. For a teaching report,
  a separate `oui` field is usually what you want.
- No per-project salt, no key rotation, no "redact vs pseudonymise" choice.

### 3.8 Evidence, sealing, retention

`EvidenceBundle` computes SHA-256 and BLAKE2b-256 for each artifact, records
size, timestamp, session id, and a custody entry, and writes an index
(`core/forensics.py:58-119`). `seal()` copies artifacts to a sealed directory,
chmods them `0444`, rewrites the hashes, writes a manifest, and chmods the
manifest `0444` (`:121-157`). `GPGSigner` can detach-sign files and verify them
(`modules/reporting/gpg_evidence.py:142-337`); `EvidenceLogger` maintains an
append-only-looking JSON log with per-entry hashes (`:340-477`).

This is the right *shape* with several important gaps:

- **The CLI never constructs a signer.** `EvidenceBundle.gpg_signer` defaults
  to `None` (`forensics.py:67`), and `seal_session` passes no signer
  (`cli/main.py:236-266`). `add()` only signs if a signer exists
  (`forensics.py:90-97`). The README's "GPG-sealed sessions" is therefore not
  true for the shipped CLI. `verify_session` checks hashes and custody fields
  but never verifies a GPG signature (`cli/main.py:178-233`).
- **"Seal" is copy + chmod, not relocation.** The source artifacts remain
  (`forensics.py:134-146`), and `0444` is reversible by the owner. It is not
  append-only or immutable storage.
- **The evidence log is not append-only.** `EvidenceLogger.add_entry` reads the
  whole JSON file, appends in memory, rewrites the whole file, and re-signs it
  (`gpg_evidence.py:407-418`). It is O(n²), has no file lock, and a crash
  between rewrite and sign leaves an unsigned log. The "chain" is a list of
  entries with hashes, not a hash chain; `ChainOfCustody.add_entry` has a
  `previous_entry_hash` and verifies linkage (`:80-139`), but `EvidenceLogger`
  does not use it.
- **Whole-file reads.** `GPGSigner.sign_file` reads the entire artifact into
  memory (`:230-245`). A 500 MB pcap is a 500 MB allocation, twice for
  sign+verify.
- **No canonical JSON.** Hashes depend on `json.dumps` formatting and key
  order. Two writers with different indentation produce different hashes.
- **Retention is a class with no caller.** `RetentionPolicy.expired()` exists
  (`forensics.py:39-55`), but nothing iterates artifacts or deletes them;
  `grep` finds no use beyond the class itself. The config fields
  `artifact_retention_days` and `log_retention_days` (`config.py:146-147`) are
  unused. Worse, `expired(None)` returns `True` (`:47-55`), so if it were wired
  up naively, artifacts with missing timestamps would be deleted first.
- `EvidenceRecord.compute_chain_hash` (`gpg_evidence.py:61-64`) is dead and
  duplicates a slightly different formula from `add_entry` (`:114-115`), which
  is a maintenance trap.

**Verdict for Crucible:** port the manifest fields and dual-hash idea; use
content-addressed storage (`artifacts/<sha256>`), canonical JSON (RFC 8785),
and Ed25519 signatures (Crucible already signs packs with Ed25519). GPG can be
an optional export for users who need it, not a core dependency. Sealing should
mean "manifest signed and artifact set frozen", not "chmod 0444".

---

## 4. Capability detection

`HardwareCompatibilityChecker` defines a `Capability` string enum
(`wifi:monitor_mode`, `wifi:packet_injection`, `ble:adapter`, `network:nmap`,
…) and a structured result with `supported`, `reason`, `remediation`, `detail`,
plus a module report that serialises to a list of checks and an `unsupported`
summary (`core/hardware_compatibility.py:17-81`). The remediation strings are
the best UX detail in the project: every failure tells the operator what to
install or which adapter class to use (`:96-107, 149-199, 230-235, 301-352`).
This is exactly the kind of output Crucible's Doctor and WiFi capability matrix
need.

The checks themselves are not trustworthy:

- **Monitor mode is inferred from `"monitor"` or `"AP"` in `iw dev info`**
  (`:149-199`). `"AP"` is present on almost every modern adapter and says
  nothing about monitor mode. A second `airmon-ng check` fallback only looks for
  the literal string "monitor mode" in output (`:176-192`).
- **Injection is inferred from monitor mode or `"other bss"`**
  (`:201-235`). The code admits it cannot confirm injection and asks the user to
  enable monitor mode, then treats "already in monitor mode" as proof of
  injection. That is an assumption, not a probe. There is no `aireplay-ng
  --test` positive control.
- **The interface is assumed to be `wlan0`/`hci0`.** `check_ble_adapter` uses
  `getattr(self, "ble_adapter", "hci0")` (`:239`), but the class never sets
  `ble_adapter`, so it always checks `hci0`. There is no hci1/hci2 selection.
- **Cypress detection contradicts itself.** `brcmfmac` is in the positive
  indicator list (`:320-330`) and then a later branch says `brcmfmac` means
  "not Cypress" (`:339-345`). The first branch wins, so a Broadcom FullMAC
  adapter is reported as FragAttacks-compatible.
- **`fragattacks_requirements` checks airodump, hcxdumptool and reaver but not
  the fragattacks tool itself** (`:359-375`). The requirements do not match the
  feature.
- **`wifi_requirements` requires nmap** for a WiFi module (`:391-402`), which
  conflates unrelated toolchains.
- **No probe evidence.** The report says "supported" but does not record the
  command, exit code, parsed output, timestamp, or interface fingerprint. A
  capability result cannot be audited or replayed.

The HAL probe compounds this: `detect_interface_capabilities` reads global
`iw phy` output and marks injection from AP mode (`hal/wifi/__init__.py:158-193`).
The tests only assert the report shape, not the truth of a single check
(`tests/test_hardware_compat.py:8-27`). There is no fixture with real `iw` output
and expected parsing.

The multi-interface story is absent: no phy↔netdev mapping, no per-radio lock,
no "internal vs external" distinction, no restore. Attack objects bind an
interface string at construction and the TUI mutates `attack.interface` when the
selector changes (`ui/tui/app.py:563-586`), which is a race waiting to happen if
an attack is running.

**What Crucible should take:** the enum/report/remediation shape, not the
checks. Split the axes:

- `ToolPresence` (binary exists, version, path, digest).
- `HardwareCapability` (supported modes from the phy, bands, channels).
- `Permission` (ambient capability / helper available).
- `ProbeResult` (a bounded positive control, with argv, output, timestamp,
  interface fingerprint, and restore status).

Then a capability is only "supported" when the relevant probe passed in the
current environment. Anything else is `Unknown`, and the UI hides unproven
actions (Crucible already says "no unproven action shown"). This is the single
most important correction to Urban's capability model.

---

## 5. Modules

### 5.1 WiFi

**Scanner.** `NetworkInfo` is a sensible dataclass (BSSID, SSID, encryption,
signal, channel, frequency, bandwidth, WPS, PMF, vendor, GPS, meta) with a
`to_dict` (`modules/wifi/scanner.py:37-87`). `ScanManager` supports
`passive_only` (airodump), `mode_switch` (managed `iw` then back to monitor),
and `direct` (`iw` in current mode) (`:429-535`). The `DIRECT` comment and the
TUI's use of it are a deliberate fix for the "opening the TUI drops internet"
bug (`:467-484`, `ui/tui/app.py:1157-1181`), which shows the authors learned
from a real failure.

Weak points:

- `IWScanBackend` runs `iw dev <if> scan -f json` and parses JSON
  (`:101-195`). Mainline `iw` does not document a JSON output mode; the only
  test mocks `b"[]"`/a JSON list (`tests/test_wifi_module.py:129-152`). If the
  binary rejects `-f json`, the scanner silently returns `[]`. At minimum this
  needs a real-fixture test and a text-parser fallback.
- `_parse_iw_json` assumes `flags` is a list, but `iw`'s JSON (where it exists)
  is not specified; WPS detection is `"wps" in flags` exact-match
  (`:159-163`). WPS is not reliably exposed by a scan anyway.
- `_parse_bandwidth` checks `vht_caps` before `he_caps`/`eht_caps`
  (`:219-229`), so an EHT AP is reported as VHT80.
- `_get_vendor` is a stub returning `None` (`:240-247`), despite `manuf` being a
  declared dependency. Airodump's parser has the same stub (`:424-426`).
- Airodump CSV parsing splits on commas naively (`:353-407`), so an SSID with a
  comma breaks the columns. It also marks WPS from the auth field, which
  airodump does not populate with WPS.
- `ScanManager.scan` returns the **cumulative** `_known_networks` cache, not the
  current scan (`:486-499`). A live UI therefore keeps showing APs that are no
  longer present. For a wardriving archive that is desirable; for a live attack
  target list it is dangerous.
- `MODE_SWITCH` calls `_ensure_mode()` (enter monitor), then managed, then
  monitor again (`:471-478`); it always leaves the interface in monitor mode.
  `PASSIVE_ONLY` also leaves it in monitor mode (`:479-482`). The TUI's `DIRECT`
  path avoids this, but any API caller of the default strategy does not.
- Channel lists include 6 GHz channels 1..233 (`:588-612`); channel numbers
  overlap 2.4/5/6 GHz and `_channel_to_freq` resolves 1..14 to 2.4 GHz first
  (`:133-140`), so 6 GHz channel 5 would be sent as 2432 MHz. The band needs to
  be explicit, not inferred from an integer.

**Attacks.** The command knowledge is useful:

- Handshake: airodump + `aireplay-ng -0` + `aircrack-ng` verification
  (`attacks/wpa.py:44-144`).
- PMKID: `hcxdumptool` + `hcxpcapngtool -o .22000` (`:147-255`).
- WPS Pixie: `reaver -K 1` plus `pixiewps` (`attacks/wps.py:23-127`).
- WPS PIN: `reaver -p` over a short PIN list (`:130-235`).
- Deauth: bounded count, optional client, optional ESSID
  (`attacks/deauth.py:22-104`).
- Kr00k: deauth then capture, `tshark` analysis, optional `r00kie` decrypt
  (`:107-304`).
- WPA3 transition: deauth then re-capture (`:307-399`).

But the safety and verification are weak:

- `HandshakeAttack` starts airodump, sleeps 2 seconds, deauths, then waits up to
  `attack_timeout` for airodump to exit. Airodump does not exit on its own; the
  only exit is the timeout. The outer `finally` does not terminate airodump if
  `aireplay-ng` raises (e.g. binary missing), so the capture process can be
  orphaned (`attacks/wpa.py:69-129`).
- `_verify_handshake` returns true if `"handshake"` and `"1"` appear anywhere in
  aircrack output (`:131-144`). `"1"` is not a handshake count. It is a weak
  proxy that will produce false positives (e.g. "1" in a timestamp).
- `PMKIDAttack` treats a non-empty pcap and a created `.22000` file as success
  (`:215-231`). It does not parse the hash line or verify a PMKID is present.
- `WPSPixieAttack` reads `proc.stdout` only after `proc.wait()` (`wps.py:92-102`).
  If reaver writes more than the pipe buffer (64 KiB), the child blocks and the
  parent waits for it to exit: a deadlock until the timeout. The same pattern
  appears in WPS PIN (`:202-208`).
- WPS PIN has no lockout detection, no delay between PINs, and a two-entry
  "OUI database" that is obviously illustrative (`:137-140`). Trying a handful
  of common PINs can lock a real AP; that belongs in an intrusive/lab mode with
  a warning.
- Deauth marks success when `aireplay-ng` exits 0 (`deauth.py:87-96`). That
  means "frames were sent", not "the client disconnected". There is no
  confirmation.
- `Kr00kAttack._analyze_kr00k` invokes `tshark -e wlan_ccmp.key` and counts the
  literal all-zero key in output (`deauth.py:236-277`). That is not a reliable
  Kr00k oracle; the field/output assumptions are unverified. The `r00kie` tool
  is optional and not commonly packaged.
- **`WPA3DowngradeAttack` in `attacks/wpa.py:258-289` is fake**: it sleeps one
  second, returns `SUCCESS`, and sets `metadata={"downgrade_forced": True}`.
  It is shadowed by the real-ish class in `attacks/deauth.py:307-399` because
  `attacks/__init__.py:8` imports from `deauth`, so the fake version is dead at
  runtime but still imported by `tests/test_sprints_new.py:31-36`, which
  asserts the fake success. `FastTransitionAttack` is also fake
  (`wpa.py:292-322`, sleeps one second, returns success with
  `ft_cap_captured=True`). This is the clearest example of tests certifying
  fiction.
- `FragAttacksWrapper` is a thin wrapper around a tool path, but its
  "vulnerable" predicate is `"vulnerable" or "success"` anywhere in stdout
  (`modules/wifi/fragattacks.py:357-362`); `success` is far too broad. The
  chipset gate marks `brcmfmac` compatible (`:141-173`) for the same reason as
  the capability checker. It requires the `fragattacks` Python tool by path
  (`:315-342`), which is plausible, but the output contract is not verified.
- `SSIDConfusionDetector` is conceptually confused. It groups scan results by
  BSSID and looks for multiple SSIDs per BSSID (`modules/ssid_confusion.py:158-186`),
  but a normal scan returns one SSID per BSSID; multi-SSID MBSSID is not
  represented as separate entries. `_is_ft_enabled` reads `network.flags`
  (`:135-152`), but `NetworkInfo` has no `flags` field (only `meta`), and the
  scanner never sets encryption to `"FT"`, so FT detection is effectively always
  false. The analyzer therefore finds nothing on real data. The evil-twin
  function writes a hostapd config to a predictable `/tmp` path containing the
  WPA passphrase (`:354-355, 421-490`), starts hostapd without putting the
  interface into AP mode, checks `proc.returncode` immediately after a 3-second
  sleep (`:360-394`), and has no scope check. It is a dangerous demo, not a
  detector.

**Reuse:** the command sequences and result dataclasses are useful domain notes.
Reimplement them in Rust behind Crucible's runner/helper; do not copy the
Python. For each attack, require a verification predicate that is stronger than
"process exited 0" (parse the capture, count handshake/PMKID lines, confirm the
client disconnected, etc.).

### 5.2 BLE

**Fast Pair scanner.** `FastPairScanner` uses bleak, filters service data for
UUID `0xFE2C`, parses a 3-byte model ID / pairing-mode flag / account-key filter
bit, and stores `BLEDevice` records (`modules/ble/fastpair.py:31-135`). The
parsing heuristic is plausible but under-specified: the code checks
`len(data)==3` for pairing mode, then bits 5-6 for account-key filter, then
`len>3` for extended model ID (`:103-116`). The tests pass a 17-byte array to
the "pairing mode" test and do not assert the model ID
(`tests/test_ble_module.py:93-135`), so the actual 3-byte case is untested.

**WhisperPair tester.** `WhisperPairTester.test_device` connects, finds the Fast
Pair service and KBP characteristic, writes a KBP request, and declares
`"vulnerable"` if the GATT write does not raise
(`fastpair.py:151-218`). This is not a vulnerability test. An ATT write can
succeed at the transport layer while the device rejects or ignores the request;
the code never waits for a KBP response, decrypts it, or validates the
pairing state. It is a false-positive generator. The same flaw exists in the
multi-strategy exploit (`:313-384`). A device that is not in pairing mode may
also be perturbed by the write. Crucible's BLE design already states the correct
criterion: connect, one valid KBP write, decrypt/validate the response,
disconnect before bonding (`plan/grill-topic-7-ble.md`).

**KBP request builder.** `_build_kbp_request` documents a layout
(type, flags, seeker 6 bytes, provider 2 bytes, salt 8 bytes, extra flag) but
builds `type + flags + target 6 + seeker 6 + salt 8` (`fastpair.py:253-311`).
The target and seeker order is reversed relative to the comment, the provider
field is missing, and `RAW_KBP` and `RAW_WITH_SEEKER` produce identical bytes.
The four "strategies" are not four strategies. The seeker default uses an Apple
OUI (`00:1A:B6`) with a random suffix (`:277-281`), which is impersonation on
top of an already speculative frame.

**Full chain.** `WhisperPairFullExploit` is a dataclass whose `__post_init__`
constructs `BlueZBondingManager` (`ble/exploit_chain.py:485-522`). That class
imports `dbus` (the C `python-dbus` package) while `pyproject.toml` declares
`dbus-fast` (`:16-24`; `pyproject.toml:44-45`), so on a clean install `dbus`
is `None` and `dbus.SystemBus()` raises `AttributeError` in the constructor.
Even if D-Bus worked, `run_full_chain` calls `exploit_with_audio`, which returns
`{"status": "kbp_bypassed"}` (`fastpair.py:445-472`), then checks
`if kbp_result.get("status") != "vulnerable"` and returns failure
(`exploit_chain.py:556-570`). The chain can never reach bonding. The subsequent
steps have their own issues: `CreateBond` is a blocking D-Bus call inside an
async method, the poll sleeps one second in a loop (`:92-140`), and
`write_account_key` writes a bare 16-byte key (or an AES-ECB-encrypted one when
a shared secret is supplied) rather than the Fast Pair AES-CTR flow
(`:202-254`). `flood_account_keys` is a persistence primitive and
is contrary to Crucible's no-persistence rule.

**HFP.** There are two implementations. `modules/ble/hfp.py` has a `start()`
that only detects a PCM device and publishes an event; it never starts
`arecord`, so `stop()` always raises `FileNotFoundError` (`hfp.py:57-112`).
`_detect_pcm_device` uses `os.popen` and fabricates a `bluealsa:MAC,PROFILE=hfp`
string rather than returning an actual ALSA PCM name (`:114-126`).
`exploit_chain.HFPAudioCapture` does spawn `arecord`, but `_find_bluealsa_pcm`
returns a raw `arecord -L` line without validating it as an ALSA PCM name and
falls back to `hw:<card>,0` (`exploit_chain.py:430-467`); the whole path is
unverified.
Audio capture from a target's microphone is a privacy-sensitive, intrusive
feature; it belongs in a lab, with explicit consent and no upload.

**KNOB/BIAS.** `KNOBBiasTester` only reads cached BlueZ properties and marks
`bias=UNKNOWN` if any classic SDP UUID is present (`modules/ble/knob_bias.py:54-83`).
It is honestly labelled as a property check, not a test, which is better than
the rest of the module. It is not a KNOB/BIAS test.

**Bettercap.** `BettercapBLEClient` is a small aiohttp REST client with timeouts
and event publishing (`modules/ble/bettercap.py:36-133`). It assumes bettercap's
API is on localhost and unauthenticated; if bettercap is configured with
credentials, it will fail. The session-per-request pattern is inefficient but
not dangerous. This is a reasonable integration shape.

**ESP32.** `esp32.py` is a passive OUI/mDNS/HTTP detector with a confidence
score. The code contains a stream-of-consciousness comment
("Company ID: 0x004C (Espressif) - wait, that's Apple. Let me check...") and an
empty pattern dict (`modules/esp32.py:68-75`), which is a strong sign it was not
reviewed. `esp32_hci.py` sends vendor HCI commands via `hcitool cmd` and
includes `dump_wifi_psk` (`modules/ble/esp32_hci.py:59-106`). That is credential
exfiltration and is explicitly out of scope for Crucible.

**Reuse:** only the Fast Pair advertisement parser idea and the `BLEDevice`
record, reimplemented from the Fast Pair spec, with a model-ID database from an
authoritative source (the project's `config/device_quirks.json` uses placeholder
IDs such as `ABCDEF`, `123456`, `FEDCBA`). Do not reuse the tester, the KBP
builder, the chain, the account-key code, or the HFP code.

### 5.3 Network

**Nmap.** `modules/network/scanner.py` is a competent async wrapper: target
validation, `-oX -`, XML parsing of hosts/ports/scripts/OS, root check for `-O`
(`:43-256`). It duplicates a near-identical class in `modules/network/__init__.py:105-368`
and `modules/network/router.py`/`nuclei.py` reimplement pieces again. The
duplication is a maintenance hazard: `ssid_confusion.py` imports
`NmapScanner` from the package, which resolves to the `__init__` copy, while
tests import the `scanner.py` copy (`tests/test_network_module.py:74-77`).
There is no test proving the two behave the same. Still, the XML parser and
validation are a useful reference for Crucible's Nmap parser.

**Nuclei.** `NucleiRunner` builds `-jsonl -` and parses findings
(`modules/network/__init__.py:370-519`). It reads stdout line-by-line but never
drains stderr, so a chatty nuclei invocation can fill the stderr pipe and block;
`await asyncio.wait_for(proc.wait(), timeout=300)` uses a hard-coded 300
instead of `self.timeout` (`:446-458`). It treats any finding as success; for
Crucible's CVE pack, a finding must carry the template ID, matched URL, and
evidence hash, and must distinguish "matched" from "exploited".

**SearchSploit.** The package copy validates numeric IDs and parses "Copied"
lines (`:567-594`); the submodule copy is separate. `get_exploit` then hands the
downloaded file to `ExploitRunner`, which executes it. The parser is fine; the
execution model is not.

**RouterSploit.** `scan_router` writes a resource script and parses every output
line as `{"raw": line}` (`:597-661`). `_parse_autopwn_output` exists in
`router.py` (tested in `test_stub_implementations.py:156-172`), but the package
copy does not use it. The test proves the parser, not the scanner.

**Cameras.** `CameraDiscovery` and `camera/enumeration.py` are large: mDNS,
UPnP, ONVIF, RTSP, HTTP fingerprinting, Basic/Digest auth, default credential
lists, config dumps, firmware extraction, CVE database. The Digest implementation
is tested against RFC 2617 (`test_stub_implementations.py:75-96`), which is a
genuinely good fixture. But default-credential testing and config dumps are
active, intrusive actions against a camera, with no rate limit or scope gate,
and the code writes captured configs/credentials into reports. Crucible's
Cameradar integration is the better boundary: let the external tool do its job,
store the evidence, and do not implement a parallel credential brute-forcer.

**MQTT and CoAP.** The MQTT suite discovers brokers, enumerates topics, brute
forces credentials, injects messages, and floods topics
(`modules/mqtt.py:82-680`). The discovery bug is concrete: it builds a
`port_str` but calls `nmap.scan(target, ScanType.PORT_SCAN)` without passing
`ports` (`:143-147`), so the default 1-1000 range misses 8883/8884/8885. Brute
force tries 9×16 credentials with two-second waits and reports success from the
`on_connect` callback (`:410-446`), but stores the found passwords in memory and
evidence. `tls_set(..., cert_reqs=0)` disables certificate verification
(`:241, 430`). The CoAP fuzzer has no receive handler and sets
`result.responses = result.sent` (`modules/network/coap_fuzz.py:46-70`); it is a
UDP flood with a fake response count. MQTT fuzzing similarly reports
`responses = sent` (`:80-102`). These are not fuzzers; they are unmeasured
traffic generators.

**Exploit runner.** The orchestrator has a useful `ExploitResult`/`ExploitProof`
shape (target, source, status, command, output, artifacts, credentials,
timestamps) and a semaphore-bounded batch (`modules/exploit/runner.py:54-187,
646-683`). But:

- It executes downloaded SearchSploit code with an interpreter and no sandbox
  (`:473-586`); options become environment variables (`:531-539`), so an
  attacker-controlled `PYTHONPATH`/`LD_PRELOAD` is possible.
- `_execute_local` ignores `self.chroot_manager` and constructs a new
  `ChrootProcessManager` with a hard-coded path (`:588-644`), which in turn has
  the broken chroot behavior from §2.4.
- `execute()` tracks `exploit_id` in `_active_exploits`, but every `_execute_*`
  creates a **new** result with a new UUID; the tracked id is popped while the
  returned id was never in the map (`:210-271`). Job bookkeeping is fiction.
- MSF RPC path marks success when a `job_id` exists (`:396-408`): creating a
  background job is not exploitation success.
- Nuclei path marks success when any finding exists (`:310-333`): detection is
  not exploitation.

### 5.4 Metasploit

`MetasploitRPC` is a full msgrpc client surface: auth, module search/info/
execute, sessions, jobs, DB, console (`modules/metasploit/rpc.py:130-631`).
**It cannot connect.** `connect()` creates a session and calls
`self._call("auth.login", ...)` (`:146-171`), but `_call` raises
`RuntimeError("Not connected")` whenever `self._connected` is false (`:209-212`).
`_connected` is only set after successful auth. The first call always raises,
the `except` disconnects, and `connect()` returns `False`. The archived report's
claim "MSF-02 corrected — RPC funcional" is not true in this tree.

Even if auth were fixed, `module_execute` returns a job/session ID and the
runner treats a job ID as success; `MsfModuleType(mod.get("type", "unknown"))`
will raise on unknown module types (`:311-334`); `_refresh_sessions` rebuilds
`MsfSessionType` and fails on unknown types (`:279-307`). `MetasploitConsole`
is more plausible but writes resource scripts to `/tmp` containing options
(possibly passwords) with default file permissions, never deletes them, and
has the newline-injection gap in `payload_options` (`modules/metasploit/console.py:44-65,
220-247, 327-347`). `execute_rc_script` on timeout kills msfconsole but does not
await the reader tasks, leaving pending tasks and partial output (`:164-195`).

**Verdict:** Crucible's decision to expose raw `msfconsole` as a standard
external tool is correct. Do not build an RPC client to work around it.

### 5.5 Reporting, HID, LLM

**Reporting.** The Markdown/HTML/JSON/PDF generator has a sensible
`AuditSession`/`Finding`/`Evidence` model and severity summaries
(`modules/reporting/generator.py:51-222`). The Markdown generator computes an
`output_path`, ignores it, writes to a **new** filename with a fresh
`int(time.time())`, and returns a **third** path (`:343-454`). If a second
boundary passes between those calls, `shutil.move` in the CLI moves a
non-existent file. There is no redaction pass; `proof_of_concept`, command
output, and credentials can land in the report. GPG signing is optional and
defaults to false unless a key is configured (`:199-222, 752-805`).

**HID.** `hid/injector.py` supports local uinput and USB gadget; `ducky.py`
parses DuckyScript v1/v3; `bt_hid.py` implements a BlueZ HID profile and
CVE-2023-45866-style injection. Crucible has dropped HID/USB gadget for a good
reason (`plan/features.md`). The code is also broken in the places that matter:
`BTHIDAttacker.__init__` never sets `self.bus`, but `_get_bus` reads
`self.bus` (`modules/bt_hid.py:284-300`); `BTHIDScanner` has the same bug
(`:735-738`). The attack always raises before the first D-Bus call. The HID
keycode map and SDP XML are tested (`test_stub_implementations.py:12-33`), but
that is unit-level correctness, not a working attack.

**LLM orchestrator.** `llm_orchestrator.py` asks a local Ollama for an ordered
exploit chain and falls back to a deterministic rule-based chain
(`modules/llm_orchestrator.py:37-106`). It is explicitly "propose only, never
execute", and the code honours that. The risks are prompt injection via
findings (SSIDs, banners) and sending target data to a local service without
redaction. For Crucible, this pattern is better used as a **teaching hint
ladder** generator: given a lab session's observed state, propose the next
concept or hint, never a real-target exploit chain.

---

## 6. UX and product surfaces

**CLI.** Typer commands: `info`, `run`, `tui`, `modules`, `verify`, `seal`,
`audit-trail`, `report`, `attack-all` (`cli/main.py:40-397`). The surface looks
right; the behavior is thin:

- `info` constructs `Config()` but never uses it (`:45-50`).
- `run` initialises core services and waits; it never creates or starts the
  WiFi/BLE plugins, so "Sentinel autonomous mode" is just a daemon with an
  event bus (`:74-127`). `--wardrive` flips two config fields after init, which
  no running module reads (`:112-117`).
- `seal` loads an existing index if present, then calls `bundle.seal()` with no
  signer (`:236-266`); `verify` checks hashes but not signatures (`:178-233`).
- `report` builds an `AuditSession` with no findings and optionally attaches
  custody metadata (`:310-356`); it is a template demo, not a report of the
  session's work.
- `attack-all` has no scope and no target list (`:359-390`).

**TUI.** 1,287 lines, four tabs (WiFi/BLE/Network/Logs) plus a Terminal tab,
data tables, confirmation modals, an event forwarder, and dynamic interface
selection. It is the most complete UI. But:

- No scope editor, so the default-deny scope blocks every attack except
  `attack-all` (see §3.2; test at `tests/test_tui_phase10.py:50-58`).
- `attack-all` creates a **third** `UrbanHackPlugin` instance, separate from
  the WiFi and BLE plugins subscribed in `_bootstrap_event_bus`
  (`ui/tui/app.py:327-369, 661-681`). Three plugins, three scanner objects, and
  repeated `save_original_mac()` calls on the same interface.
- The Terminal tab uses `create_subprocess_shell` (`:1262-1270`), an arbitrary
  local shell with no audit record.
- `GPS Wardrive` performs one scan and stops (`:642-659`), not a continuous
  wardrive.
- The 802.11r button calls the SSID-confusion detector, whose FT detection
  cannot fire (`:617-639`), so the button always reports zero.
- The compatibility button runs the synchronous checker in `to_thread`
  (`:683-703`), which is the right way to call it, but the underlying checks
  have the false positives from §4.

**Web UI.** A single static `index.html` with a login/token flow, attack cards,
WiFi/BLE/network scan buttons, and a WebSocket log (`ui/web/index.html`). It
auto-mints a token if none is stored (`:191-212`), stores it in
`localStorage`, and builds attack cards with `innerHTML` using `escapeHtml`
(which does not escape single quotes) plus `escapeJs` (which does not escape
backslashes or newlines) (`:261-325`). Attack names come from the static
registry today, so this is low-risk, but it is a bad pattern to carry into a
React UI. "Run" sends `params: {}` (`:287-299`), so it cannot satisfy the
scope/handler contract; it mostly produces denials or dead dispatches.

**Attack-all.** The product idea is "fan out every discovered target against
every attack variant in parallel". It is implemented with `asyncio.gather` and a
semaphore of 20 (`modules/urban_hack.py:92-96, 510-598`). It has no scope, no
per-target selection, no confirmation of which stored targets are in scope, and
no job status. A single click can attack every AP ever stored in the database.
This is the most dangerous product feature in the project. Crucible should not
have an "attack all" button; it can have a "run the selected checks on the
project's in-scope targets" batch, with a preflight plan and one job per target.

**Job model and event contracts.** The API returns a UUID and emits
`attack.started` / `attack.completed` / `attack.error`; the TUI also listens for
module events such as `wifi.scan_complete` and `wifi.scan.completed` (two
spellings). `AttackEventNormalizer` was written to bridge these
(`core/attack_event_adapter.py:25-150`), but it is never subscribed outside its
test. There is no job state machine, no persisted job, no cancellation, no
`denied` state in the API's public contract, and no way to retrieve results by
job id. The tests mostly assert that an event was published, not that the job
completed or produced a verified result.

**Maps/wardriving.** `GeoMapper` reads gpsd over asyncio streams with a
per-read timeout (a real fix for a hang; `modules/wifi/managers.py:896-943`),
stores snapshots, and exports KML/WiGLE CSV/Kismet netXML/JSONL
(`:862-1108`). The export code is naive: WiGLE timestamps are ISO strings, not
the required `yyyy-MM-dd HH:mm:ss`; the Kismet XML is not the real netxml
schema; `WardriveMode` calls `network.get(...)` on `NetworkInfo` objects
(`:1157-1164`), which raises. `GeoMapper.get_position` does
`max(epx, epy)` without handling `None` (`:945-954`), which can raise if gpsd
emits `null`. The `wardrive_ml.cluster_grid` bins by grid cell, not by AP, and
stores the first cell's BSSID as the cluster's BSSID (`modules/wifi/wardrive_ml.py:36-62`);
the "coverage report" is a cell list, not an AP coverage model.

**WiGLE lookup.** `WigleClient` sends a BSSID to `api.wigle.net` with Basic auth
(`modules/wifi/wigle.py:28-79`). The config fields it looks for
(`wigle_api_name`, `wigle_api_key`) do not exist on `Config`, so it is dead by
default. Even if enabled, it discloses the target being audited to a third
party. Crucible's default is "nothing is uploaded" (the only designed exception
is BLE privacy level C's explicit user-provided endpoint); this belongs behind
an explicit per-query opt-in, if at all.

**Product verdict.** The UI ambition is real, but the product is not operable:
the happy path (scan → select → attack → see result) is broken by the scope
default, the missing storage init, the missing job store, and the handler/API
contract mismatch. The one path that bypasses the scope (`attack-all`) is the
one that should not exist. This is the opposite of Crucible's "every feature
names the test that proves it".

---

## 7. Tests

**Volume and shape.** 31 files, 218 distinct test function names, ~4,275 lines.
The suite uses pytest-asyncio, `unittest.mock.AsyncMock`, FastAPI
`TestClient`/`ASGITransport`, Textual `run_test`, and a `mac80211_hwsim`
fixture. It is much larger than a typical student project and contains some
genuinely good ideas.

**Well tested (worth adapting):**

| Test | What it proves | Quality |
|---|---|---|
| `tests/test_session_scope.py` (176 lines) | Every branch of the allowlist contract, including the empty-set and master-switch cases | Excellent pure unit tests |
| `tests/test_session_scope_guard.py` (247 lines) | Closed scope denies, open scope executes, for three handler paths; positive controls prevent false passes | Excellent pattern |
| `tests/test_session_scope_guard_bypass.py` (212 lines) | Same for BT HID and BLE test paths | Good pattern, but skips without D-Bus |
| `tests/test_event_contract.py` | Normalizer maps `wifi.scan_complete` to `attack.completed` with the same correlation id | Good shape; normalizer is dead in production |
| `tests/test_network_module.py` | Nmap rejects `'; rm -rf /`, empty/invalid XML returns `[]`; SearchSploit rejects non-numeric IDs | Useful security regressions |
| `tests/test_stub_implementations.py` | HID keymap, SDP XML well-formedness, PMKID `.22000` parsing, Kismet escaping, Digest RFC 2617 vector, FragAttacks frame count, SLSA fail-closed, RouterSploit parser | Mixed: several are good pure tests; some certify fake behavior |
| `tests/test_concurrency_ordering.py` | `acquire_multiple` uses a deterministic lock order | Good idea; stubs the pool, misses the holder bug |
| `tests/test_hardware_compat.py` | Report shape and remediation presence | Too shallow to catch the false positives |

**Mocked or environment-bound:**

- All WiFi/BLE hardware tests patch `asyncio.create_subprocess_exec` or
  `bleak.BleakClient`. They prove command construction and parsing, not radio
  behavior.
- `test_wifi_module.py` (766 lines) mocks subprocesses and asserts happy-path
  parsing. It is the largest test file and still does not exercise a real `iw`
  output fixture.
- `test_e2e.py` has a `mac80211_hwsim` fixture that runs `modprobe` and unloads
  the module (`:34-95`). It requires root and mutates the host kernel. It then
  patches `create_subprocess_exec` anyway (`:223-229`), so the "E2E" test does
  not use the virtual radio for the scan. The same file calls
  `scanner.scan(interface=..., duration=2)` although `WiFiScanner.scan` takes
  `(channels, duration)` (`:229`), and asserts `result.success`/`result.message`
  on `AttackResult`, which has neither (`:255-256`). As written, this test
  cannot pass. CI ignores the file (`.github/workflows/ci.yml:39`).
- `test_ble_module.py` defines a `MockBleakClient` but mostly patches
  `bleak.BleakScanner`; the "pairing mode" test uses 17 bytes and never asserts
  the model ID (`:93-135`). CI ignores this file too.

**Aspirational or actively misleading:**

- `tests/test_sprints_new.py:30-45` asserts that the fake WPA3 and FT attacks
  return `"success"` and set `downgrade_forced`/`ft_cap_captured` after a
  one-second sleep. The test encodes the fiction as a requirement.
- `tests/test_stub_implementations.py:175-213` calls handshake, PMKID, WPS
  Pixie and WPS PIN "passive WiFi variants" and asserts that `attack-all`
  schedules them with active attacks off. This is a safety bug encoded as a
  passing test.
- `tests/test_plugin_manager.py:19-28` injects a class into a private map, so
  entry-point discovery, dependency ordering, and hot reload are untested.
- `tests/test_hardware_compat.py` only checks that results exist; a checker that
  always returns `supported=True` would pass.
- `tests/test_tui_phase10.py:50-58` asserts `wifi.attack_denied` from the
  default scope. It proves the TUI cannot attack, which is the opposite of a
  product happy path.
- `tests/test_api_integration.py` tests auth, health, interface listing and
  rate limiting, but not a successful scan-to-result job. The "job" tests only
  assert a UUID is returned.
- `tests/test_attacks_execute.py` uses an open wildcard scope (`"*"`) and
  `target: "*"` to get past the gate, hiding the API/handler mismatch. The
  "exploit with guard rails satisfied" test asserts HTTP 200 even though the
  runner fails internally because no SearchSploit backend is configured
  (`:151-177`).

**Gaps:** no test for retention, evidence signing/verification, chroot mode,
parent-process seccomp application, CLI `seal`/`verify`, WebSocket broadcast,
`attack-all` scope, the module registry resolving to real classes, or a real
`iw`/`airodump`/nmap fixture. CI excludes the two hardware files and the
project's own correction note lists three pre-existing failures.

**Recommendation for Crucible:** adapt the *test patterns and fixtures*, not the
suite:

- Pure scope tests with every denial reason.
- Positive-control guard tests for every active path, plus a static "guard
  coverage" test that enumerates `JobKind`s and fails if one has no denial test.
- Fixture-driven capability tests with fake `PATH` binaries and captured real
  `iw`/`airodump` output.
- Event schema snapshots and a property test that every job emits exactly one
  terminal event with a monotonically increasing `seq`.
- Handshake/PMKID parsers against the `.22000` fixture from
  `tests/test_stub_implementations.py:37-47`.
- Kismet/WiGLE escaping and timestamp tests using a fake clock.
- Never `modprobe` in CI; never patch the process launcher in an E2E test that
  claims to use a virtual radio.

---

## 8. Licensing

### 8.1 MIT → GPL-3.0

MIT is compatible with GPL-3.0. Code under MIT can be incorporated into a
GPL-3.0 work; the combined work is distributed under GPL-3.0, and the MIT
copyright and permission notice must be retained for the MIT-covered portions.
The MIT text imposes no copyleft of its own; it requires the notice in "all
copies or substantial portions of the Software".

**Problem: the repository declares MIT but contains no `LICENSE` file.**
`README.md:4` shows an MIT badge and `pyproject.toml:10` sets
`license = {text = "MIT"}`, but `git ls-files` has no `LICENSE`, `COPYING`, or
`LICENSE.md`. The MIT permission text is therefore not actually distributed.
For reuse, either:

1. Ask the owner (same person) to add the standard MIT text with the correct
   copyright line to Urban, or
2. Record a written relicensing/attribution statement in Crucible's provenance
   files, signed by the copyright holder, covering the specific files reused.

Option 1 is cleaner and fixes Urban too.

### 8.2 Mixed provenance inside Urban

This is the part that requires care. Urban's own integration note says it
incorporated ideas/code from:

- **WPair** (`wpair-app`, Android/Kotlin, Apache-2.0) — Fast Pair/WhisperPair
  scanner, tester, exploit chain, HFP.
- **Stryker** (`strykerapp`, Android/Java, GPL-3.0) — WiFi, handshakes, MAC
  changer, router scan, HID, USB arsenal, Metasploit, GeoMac.

`docs/archive/INTEGRATION_ANALYSIS.md:11-12` and its "WPair Scanner.kt → Python"
line (`:120`) make the derivation explicit. `modules/ble/fastpair.py:98` says
"same logic as Android/WPair". There are no Apache-2.0 NOTICE files or
GPL headers in the tree.

Consequences:

- Urban's blanket MIT declaration may not be valid for the WPair/Stryker-derived
  portions. MIT cannot unilaterally relicense Apache-2.0 or GPL-3.0 code.
- Apache-2.0 is compatible with GPL-3.0, but it requires retaining copyright and
  NOTICE information and includes a patent grant/termination clause. Copying
  those portions without the notice is a compliance bug.
- GPL-3.0 code is compatible with Crucible (also GPL-3.0), but must be attributed
  to Stryker, not Urban.
- Crucible is already a GPL-3.0 derivative of StrykerOSS (`ATTRIBUTION.md`), so
  the GPL side is not a new obligation; the Apache side is.

**Practical rule:** treat Urban as **"MIT declared, mixed provenance"**. Reuse
only files that look original to Urban (the core contracts, pure parsers,
tests), and even then add the MIT notice. Do **not** copy `fastpair.py`,
`exploit_chain.py`, `bt_hid.py`, `hid/`, `camera/`, or the TUI/Web UI without
tracing each function to WPair/Stryker and carrying the original license. For
Crucible's BLE/HID work, reimplement from the public Fast Pair spec, BlueZ
D-Bus docs, and CVE write-ups. Crucible's BLE design already says the Linux
engine is a new implementation, so this is consistent.

### 8.3 What can be reused with attribution

| Item | License basis | How to use |
|---|---|---|
| `SessionScope` concept and tests | MIT-declared, original-looking | Reimplement in Rust; adapt the test cases with an MIT notice |
| Capability enum/report/remediation shape | MIT-declared, original-looking | Reimplement schema; no code copy needed |
| Event envelope, DLQ concept | MIT-declared, original-looking | Reimplement in Rust; do not copy the bus |
| Evidence manifest fields, dual hashes | MIT-declared, original-looking | Reimplement with canonical JSON + Ed25519 |
| `.22000` parser fixture, Kismet escaping, Digest vector | Test data/code, MIT-declared | Copy fixtures with notice; verify against the spec |
| Command knowledge (airodump/hcxdumptool/reaver flags) | Facts/commands, not copyrightable | Use freely; verify against current tool versions |
| Fast Pair advertisement bit layout | Protocol fact | Reimplement; use an authoritative model database |
| WiGLE/Kismet/KML export field names | Format facts | Reimplement; fix timestamps/escaping |
| WPA3/FT/Kr00k/SSID-confusion descriptions | Ideas/research | Use as CVE references and lab recipes, not as code |

### 8.4 Attribution text to add

Add to `crucible/ATTRIBUTION.md` (provenance only; not UI):

```text
Design reference and selected test fixtures:
Urban Hack Sentinel, https://github.com/the repository owner/urban-hack-sentinel
Commit d3d1db8 (2026-08-11). Copyright (c) 2025-2026 Urban Hack Sentinel contributors
(the repository owner) and contributors. Licensed under the MIT License.
Used with the copyright holder's permission. No Urban Hack Sentinel
runtime code is included in the shipped binary; see
THIRD-PARTY-NOTICES.md for the specific files.
```

Add a `LICENSES/MIT-urban-hack-sentinel.txt` containing the standard MIT text
and the copyright line, and a `research/upstream/urban-hack-sentinel/README.md`
recording the commit, the files consulted, and what was reused (design vs test
fixture vs code). If any code is ported, put an SPDX header in the ported file:

```rust
// SPDX-FileCopyrightText: 2025-2026 Urban Hack Sentinel contributors
// SPDX-License-Identifier: MIT
// Ported from Urban Hack Sentinel; see LICENSES/MIT-urban-hack-sentinel.txt.
```

Because Crucible is GPL-3.0, the combined distribution remains GPL-3.0. If the
owner prefers a single license for the ported code, a written statement that
the owner relicenses the identified MIT portions under GPL-3.0 is sufficient,
provided no third-party contributors' code is involved. Confirm the copyright
line with the owner; the git history contains `the repository owner`,
`Andreas_Catarinus`, and `Remediation Agent`, and the legal name should be the
one the owner wants to assert.

---

## 9. Twelve ideas to adopt in Crucible

Each entry gives the idea, why it matters, where it maps, and an effort estimate
for the Crucible scaffold (S ≤ 2 days, M 3–7 days, L > 1 week).

### 9.1 Project scope with a single default-deny authorize gateway

**Why.** Urban's best safety idea is a small, pure allowlist that denies when
the master switch is off, when the target set is empty, or when the category set
is empty (`core/session_scope.py:21-89`). It is orthogonal to Crucible's Safety
Mode: Safety Mode decides *how far* a check may go, scope decides *where* it may
go. Crucible's projects already have targets; a project scope can be populated
from those targets without adding a per-run consent prompt, preserving the
owner's "no per-target prompt" decision.

**Maps to.** `src-tauri/src/scope.rs`; `projects`/`targets` tables; every
`JobKind` that touches a network; the CVE runner, Arsenal runner and WiFi/BLE
adapters. UI: project header shows "Scope: 2 WiFi APs, 10.0.0.0/24, 3 BLE
devices" and a closed-lock badge when no scope is set.

**Effort.** M (3–5 days including UI and tests).

**Do not copy.** The raw string equality. Use typed targets
(`Ip/Cidr/Mac/Bssid/Ssid/Host/Url`), canonical case, CIDR membership, and an
expiry. Do not make it a per-action modal.

### 9.2 Capability report with probe evidence, not inference

**Why.** Urban's `CompatibilityResult` has `supported`, `reason`, `remediation`,
`detail`, and a module report that serialises cleanly
(`core/hardware_compatibility.py:36-81`). The remediation strings are the best
operator UX in the project. Crucible's Doctor and WiFi capability matrix need
exactly this shape, but with *proof*.

**Maps to.** `src-tauri/src/tools` (manifest + probe), `src-tauri/src/wifi`
(phy/interface capabilities), `src-tauri/src/ble`, `src/features/doctor`,
`src/features/wifi` action matrix.

**Effort.** M (4–6 days: schema, fake-PATH fixtures, three probes).

**Do not copy.** The checks. "AP in iw output" is not injection; "monitor mode"
is not injection; global `iw phy` is not per-interface. Record the probe argv,
exit code, parsed output, timestamp and interface fingerprint. Anything not
probed is `Unknown`, and the UI hides the action.

### 9.3 Persisted job model with one terminal event

**Why.** Urban's API returns a UUID but has no job table, no status, no cancel,
and no result retrieval (`ui/api/routers/wifi.py:134-136`). Its event names drift
between `wifi.scan_complete`, `wifi.scan.completed`, `attack.completed`, and
`urban_hack.attack_all_complete`. Crucible's plan already says a `Job` store is
the source of truth (`plan/architecture.md`, "Runner contract"); Urban shows
what happens without it.

**Maps to.** `src-tauri/src/runner` + `src-tauri/src/storage` `jobs` table +
`src/platform` typed event bridge + `src/features/*` stores.

**Effort.** M (5–7 days; it is the backbone for every other feature).

**Do not copy.** The in-memory bus, priority field, or boolean-returning
publish. Persist before spawn; assign `seq`; emit exactly one of
`succeeded/failed/cancelled/denied`; make `/jobs/{id}` (or the Tauri equivalent)
real.

### 9.4 Evidence bundle with canonical hashes and a signed chain

**Why.** Urban gets the fields roughly right: path, SHA-256, BLAKE2b-256, size,
timestamp, session id, custody entries, and a sealed manifest
(`core/forensics.py:58-157`). Crucible's reports/evidence need that plus
canonical JSON and a signature it already knows how to make (Ed25519).

**Maps to.** `src-tauri/src/reports`, `projects/evidence`, `reports` table,
`content/` pack signing key, `src/features/projects` evidence list.

**Effort.** M (4–6 days).

**Do not copy.** GPG as a core dependency, whole-file reads, `chmod 0444` as
"sealing", or a rewritten JSON log. Use content-addressed storage, RFC 8785
canonical JSON, one hash chain, and a detached Ed25519 signature over the
manifest.

### 9.5 Retention policy for logs and full evidence only

**Why.** Urban defines a `RetentionPolicy` with TTL + grace but never calls it
(`core/forensics.py:39-55`). Crucible's data-model decision is explicit: findings
and projects stay until the user deletes them; logs/full evidence may have a TTL
(`plan/grill-topic-8-data-model.md`). A tested retention object prevents both
unbounded growth and accidental deletion.

**Maps to.** `src-tauri/src/storage` maintenance job, Settings → Data, project
export/delete flow.

**Effort.** S (1–2 days).

**Do not copy.** `expired(None) == True`. Unknown timestamps must mean "keep",
and deletion must show a preview and offer export first.

### 9.6 Tool manifest with explicit integrity enforcement

**Why.** Urban's `BinaryManifest`/`BinaryVerifier` has the right shape: name,
path, optional SHA-256, and enforcement levels `skip/warn/enforce`
(`core/binary_manifest.py:24-120`). In practice no hash is populated, so every
check passes. Crucible depends on external native tools and static downloads;
a manifest is a cheap supply-chain check.

**Maps to.** `src-tauri/src/tools` (already planned), Doctor, installer/download
verification, `plan/features.md` "Toolchain manager".

**Effort.** S–M (2–3 days).

**Do not copy.** The "no hash means pass" default for tools that are security
relevant. Pin a digest for downloaded static tools (Crucible already does this
for Nuclei/Cameradar), and record the version in job evidence.

### 9.7 Executable-only content registry (no dead inventory)

**Why.** Urban's `/attacks` lists 14 modules, but only two have handlers; most
class paths do not resolve (`modules/__init__.py:26-42`). The UI shows actions
that cannot run. Crucible's CVE pack and Arsenal are content-driven; an
inventory that lies is worse than no inventory.

**Maps to.** `content/` CVE/lab/Nuclei/Arsenal manifests, `src-tauri/src/cve`,
`src/features/cve-pack`, `src/features/arsenal`.

**Effort.** S–M (2–4 days).

**Do not copy.** The string registry. Resolve every entry at load time, validate
its schema and signature, and filter the UI to entries with a variant for the
current Safety Mode. A content entry with no proof fixture is not listed.

### 9.8 Dry-run that produces a plan, never a fake success

**Why.** Urban's `dry_run` returns `{"dry_run": true}` and a success event
without resolving a target, checking scope, or showing argv
(`ui/api/routers/attacks.py:128-133`). That trains users to distrust the
button. Crucible's helper/runner can compute a real plan before execution.

**Maps to.** CVE runner, Arsenal, WiFi/BLE action matrix, "Preview" in the
confirmation sheet.

**Effort.** S (1–2 days).

**Do not copy.** The success event. A dry run returns
`Planned { tool, argv, target, scope_decision, mode, expected_effect }` or
`Denied { reason }`, with no side effects and no job state beyond `planned`.

### 9.9 One-owner radio lock across WiFi and BLE

**Why.** Urban has a `ResourcePool` with a `RADIO` resource limited to one
(`core/concurrency.py:286-303`), but no module uses it, and the pool's grant path
leaks the slot (`:212-242`). The result is concurrent scanners/attacks on one
interface. Crucible has one attack adapter and one BLE adapter; both can
contend for USB/phy resources and for the operator's attention.

**Maps to.** `src-tauri/src/netns` supervisor, `src-tauri/src/wifi`,
`src-tauri/src/ble`, `src-tauri/src/runner` job admission.

**Effort.** S (1–2 days) for the lock + cancellation tests.

**Do not copy.** The holder-id bug. Use a token guard (`RadioGuard`) returned by
`acquire`, release on drop, and test acquire/release/cancel under `tokio` with
two tasks. Do not make BLE wait forever behind a long WiFi capture; expose the
queue and a cancel.

### 9.10 Wardriving/export schema with local-only defaults

**Why.** Urban's `GeoMapper` snapshot shape (BSSID, SSID, timestamp, GPS,
channel, RSSI) and its KML/WiGLE/Kismet/JSONL exports are a useful starting
point (`modules/wifi/managers.py:978-1108`). Crucible plans GeoMac and reports;
the format details are easy to get wrong.

**Maps to.** `src-tauri/src/reports`, `src/features/geomac`, KML/CSV/netXML
export, project evidence.

**Effort.** M (3–4 days including fixture tests).

**Do not copy.** The ISO timestamps in WiGLE CSV, the invalid Kismet netxml
schema, the naive comma splitting, or the WiGLE/Hashtopolis upload. Default to
local files; make any network lookup an explicit, per-query opt-in with a
redaction preview.

### 9.11 Fast Pair advertisement + model lookup, passive only

**Why.** Fast Pair model ID is a high-value, low-risk BLE signal. Urban's
scanner parses the 0xFE2C service data and stores a `BLEDevice`
(`modules/ble/fastpair.py:31-135`); the model lookup is the useful part.
Crucible's BLE page plans "Fast Pair model lookup" and passive/firmware
verification (`plan/features.md`).

**Maps to.** `src-tauri/src/ble`, `src/features/ble`, signed model database.

**Effort.** S (2–3 days parser + model DB integration).

**Do not copy.** The placeholder quirks database (`config/device_quirks.json`
uses `ABCDEF`, `123456`, `FEDCBA`), the KBP write-as-test, or the exploit chain.
Use the KU Leuven `device-info.json`/`model_ids.csv` source named in Crucible's
BLE design, signed and versioned, and fail closed when the key is missing.

### 9.12 Teaching result card: expected vs observed, evidence hash, remediation

**Why.** Urban's capability results and attack results carry `reason`,
`remediation`, `error_message`, `output_files`, and timestamps; the best UI
surfaces use them (`core/hardware_compatibility.py:36-81`,
`modules/wifi/attacks/base.py:28-68`). Crucible's differentiator is teaching
review; a result card that explains *why* a check failed and *what to do next*
is more valuable than another raw console.

**Maps to.** `src/features/cve-pack` result view, lab review, teaching review
bundle, reports.

**Effort.** S–M (2–3 days).

**Do not copy.** Free-text-only errors. Define a `reason_code` enum and a
`remediation` string; show the evidence hash, the tool/version, the expected
marker and the observed marker, and a link to the reference/patch note. This is
also the right place to use the LLM idea: generate hints, not exploit steps.

---

## 10. Reject or defer

### 10.1 Reject: the chroot/process-hardening stack

`ProcessManager` applies seccomp/capabilities in the parent
(`core/process_mgr.py:287, 426-464`); `ChrootProcessManager` runs host
`mount --bind` commands and often skips `chroot` entirely
(`core/chroot_process.py:117-134`); `nsenter` targets PID 1 (`:114`); the
`nsexec` binary is not a standard util-linux tool (`process_mgr.py:387-424`).
Crucible explicitly rejects chroot and has a root helper with an argv allowlist.
Copying any of this would be a regression. **Reject.**

### 10.2 Reject: in-process plugin manager and hot reload

No entry points are registered, the only test injects a private class, hot
reload references a field that is never set, and the model executes arbitrary
third-party code in the backend (`core/plugins.py:204-646`). Crucible's content
packs are signed, declarative, and validated. If executable extensions are
needed, run them out of process under the helper. **Reject.**

### 10.3 Reject: the Metasploit RPC client and console wrapper

The RPC client cannot authenticate (`modules/metasploit/rpc.py:146-212`); it
treats a job ID as exploit success; the console wrapper writes resource scripts
with secrets to `/tmp` and has a newline-injection path. Crucible's decision to
expose raw `msfconsole` as a standard tool is correct. **Reject.**

### 10.4 Reject: HID, BT HID, ESP32 HCI, account-key persistence

Crucible has dropped HID/USB gadget because the host has no UDC
(`plan/features.md`). Urban's BT HID attack is broken before its first D-Bus
call (`modules/bt_hid.py:284-300`); `esp32_hci.dump_wifi_psk` is credential
exfiltration (`modules/ble/esp32_hci.py:92`); account-key write/flood is
persistence (`modules/ble/exploit_chain.py:185-284`). All violate Crucible's
hard boundaries. **Reject.**

### 10.5 Reject: attack-all fan-out

One click/request attacks every AP/device ever stored, bypasses the session
scope, schedules active handshake/PMKID/WPS with the active flag off, and has no
job status (`modules/urban_hack.py:510-598`; `ui/api/routers/attacks.py:175-196`).
Replace with "run selected checks on in-scope project targets", one job per
target, preflight plan, cancellable. **Reject the feature; keep the batch idea
only in that bounded form.**

### 10.6 Reject: speculative CVE detectors presented as verdicts

WPA3 downgrade and FT are fake one-second successes (`attacks/wpa.py:258-322`);
Kr00k uses an unverified `tshark` field (`attacks/deauth.py:236-277`);
FragAttacks marks "success" anywhere in output (`fragattacks.py:357-362`);
SSID-confusion FT detection cannot fire because `NetworkInfo` has no `flags`
(`ssid_confusion.py:135-152`). These are useful as CVE references and lab
recipes, not as shipped checks. **Reject as implementations; keep as research
inputs.**

### 10.7 Reject: MQTT/CoAP fuzzing, floods, camera default-credential brute force

CoAP counts sent packets as responses (`network/coap_fuzz.py:69`); MQTT fuzzing
does the same (`:101`); MQTT brute force has no lockout handling and stores
found passwords (`modules/mqtt.py:410-456`); camera enumeration tests default
credentials and dumps configs with no scope or rate limit
(`modules/camera/enumeration.py:256-433`; there is a concurrency semaphore and
a 5-second HTTP timeout, but no inter-attempt delay and no scope gate). These
are intrusive/destructive actions that belong in a lab or an external tool, not
a one-click module.
**Reject.**

### 10.8 Reject: WiGLE/Hashtopolis upload and LLM exploit chains

WiGLE lookup sends a target BSSID to a third party (`modules/wifi/wigle.py:28-79`);
Hashtopolis uploads captured hashes (`core/offloading.py:43-94`); the LLM
orchestrator sends findings to a local model and proposes exploit chains
(`modules/llm_orchestrator.py:37-106`). Crucible's default is "nothing is
uploaded" (BLE level C is the designed, explicit exception). A local LLM can be
a teaching hint generator with redaction, but not an exploit planner.
**Reject the uploads; defer the LLM to the teaching surface.**

**Defer, not reject:** HFP audio capture (privacy-sensitive, lab-only), KNOB/BIAS
(property inspection only, needs a real test design), the scheduler (no product
need yet), and Prometheus/health (desktop app, Doctor covers it). Revisit only
with a concrete feature and a proof test.

---

## 11. Concrete contracts worth porting

These are sketches, not copies. They fix the specific failures above.

### 11.1 `SessionScope` (Crucible: project scope + Safety Mode)

```rust
pub struct Scope {
    pub allow_active: bool,
    pub targets: Vec<Target>,
    pub categories: BTreeSet<Category>,
    pub expires_at: Option<DateTime<Utc>>,
    pub note: String,
}

pub enum Target {
    Ip(IpAddr),
    Cidr(IpNet),
    Mac(MacAddr),
    Bssid(MacAddr),
    Ssid(String),
    Host(String),
    Url(Url),
}

pub enum Category { Wifi, Ble, Lan, Web, Cve, Arsenal, Lab }

pub struct Action<'a> {
    pub category: Category,
    pub target: &'a TargetRef,
    pub mode: Mode,       // Safe | Intrusive | Destructive
}

pub fn authorize(scope: &Scope, action: &Action<'_>) -> Result<(), Denial>;

pub enum Denial {
    NoActive,
    EmptyTargets,
    EmptyCategories,
    TargetNotAllowed,
    CategoryNotAllowed,
    ModeNotAllowed,
    Expired,
}
```

Rules:

- Default `Scope` has `allow_active=false`, empty targets, empty categories.
- `TargetRef` is built from the **resolved** job target (e.g. the BSSID the
  scanner returned), never from a free-form UI string.
- `authorize` is the only gate; `CveRunner`, `ArsenalRunner`, `WifiAdapter`,
  `BleAdapter` and `LanScanner` call it before any side effect. A static test
  enumerates `JobKind` and fails if a kind has no authorize call.
- Store `scope_hash = sha256(canonical(scope))` in every job and evidence
  manifest. A scope change does not retroactively legitimise old jobs.
- Wildcards are not allowed; `0.0.0.0/0` must be typed as a CIDR and is shown
  as "all addresses" with a warning. Do not implement `"*"` string matching.
- The UI may auto-populate the scope from project targets when the user adds a
  target; that is the authorization act. Do not add a per-run modal.

### 11.2 Capability enum and check report

```rust
pub enum CapabilityId {
    WifiMonitor, WifiInjection, WifiAp, WifiScan,
    BleAdapter, BleGatt, BleFastPair,
    ToolNmap, ToolNuclei, ToolHashcat,
}

pub enum CheckState { Supported, Unsupported, Unknown, NeedsPrivilege, Stale }

pub struct ProbeEvidence {
    pub argv: Vec<String>,
    pub exit_code: Option<i32>,
    pub parsed: serde_json::Value,
    pub fixture: Option<String>,
}

pub struct Check {
    pub id: CapabilityId,
    pub state: CheckState,
    pub reason: String,
    pub remediation: String,
    pub evidence: Option<ProbeEvidence>,
    pub checked_at: DateTime<Utc>,
    pub subject: String, // interface/phy/adapter fingerprint
}

pub struct CheckReport {
    pub subject: String,
    pub checks: Vec<Check>,
    pub overall: Overall, // Ready | Degraded | Blocked
    pub fingerprint: String,
}
```

Separate four axes so the UI can say the truth: tool present vs hardware
supported vs permission granted vs probe passed. A check with no probe evidence
is `Unknown`. A monitor/injection check must run in the attack namespace and
restore state; record the restore result. The report is cacheable by
`fingerprint` (USB path + MAC + phy + driver + tool version).

### 11.3 Event schema

```json
{
  "schema": 1,
  "job": "01J8Z3K4Q7",
  "seq": 42,
  "ts": "2026-12-14T10:00:00Z",
  "kind": "job.output",
  "source": "runner",
  "payload": { "stream": "stdout", "line": "..." }
}
```

Closed `kind` set:

```
job.queued | job.started | job.output | job.progress | job.artifact
job.denied | job.succeeded | job.failed | job.cancelled
```

Rules:

- `seq` is monotonically increasing per job, assigned by the store, not by the
  producer.
- Exactly one terminal event (`succeeded/failed/cancelled/denied`) per job.
- `job.denied` carries `reason_code` from `Denial` plus a human message; do not
  use a free-text-only error.
- Output events are capped in memory; the full stream goes to JSONL.
- Secrets are redacted before the event is persisted; `job.output` has a
  `redacted: true` marker when relevant.
- The UI never infers completion from a timer or from process exit alone; it
  waits for the terminal event and a reaped child.

### 11.4 Evidence bundle

```json
{
  "schema": 1,
  "bundle_id": "01J8Z4...",
  "job_id": "01J8Z3K4Q7",
  "project_id": "01J8...",
  "created_at": "2026-12-14T10:05:00Z",
  "tool": { "name": "nmap", "version": "7.95", "argv": ["nmap", "-sT", "10.0.0.5"] },
  "scope_hash": "sha256:...",
  "mode": "safe",
  "artifacts": [
    {
      "id": "art_01",
      "path": "artifacts/sha256/ab/cd/abcdef...",
      "sha256": "abcdef...",
      "blake2b256": "1234...",
      "bytes": 4096,
      "media_type": "application/xml",
      "created_at": "2026-12-14T10:04:59Z",
      "redaction": "standard"
    }
  ],
  "custody": [
    { "seq": 1, "action": "created", "artifact": "art_01", "prev": "", "hash": "sha256:..." }
  ],
  "signature": { "alg": "ed25519", "key_id": "...", "sig": "base64..." }
}
```

Rules: store artifacts content-addressed; hash the canonical manifest (RFC
8785) without the signature; sign with the Crucible pack key or a per-install
key; keep the original intact; "seal" means "manifest signed and artifact set
frozen", not chmod. Export a GPG signature only as an optional compatibility
feature.

### 11.5 Retention policy

```rust
pub struct Retention {
    pub logs_days: u32,
    pub evidence_days: u32,
    pub full_evidence_days: u32,
    pub keep_findings: bool,       // always true in Crucible
    pub unknown_timestamp: UnknownPolicy, // Keep
    pub legal_hold: bool,
}
```

Behavior: findings/projects are never auto-deleted; logs and full evidence can
expire; `unknown_timestamp=Keep`; deletion runs as a maintenance job with a
dry-run preview, an export-first prompt and an audit record. A fake-clock test
proves only eligible items are removed.

### 11.6 Content pack / plugin interface

```json
{
  "id": "cve.cve-2025-36911",
  "version": "1.0.0",
  "kind": "cve",
  "min_app": "0.1.0",
  "capabilities": ["ble.gatt", "ble.fast_pair"],
  "categories": ["ble"],
  "modes": ["safe", "intrusive", "destructive"],
  "entrypoints": { "probe": "probe.sh", "run": "run.sh" },
  "files": [ { "path": "probe.sh", "sha256": "..." } ],
  "signature": { "alg": "ed25519", "key_id": "...", "sig": "..." }
}
```

Rules: declarative manifest, signed, validated at load; entrypoints are argv
arrays run under the helper; no arbitrary Python import; no network at load;
capabilities and categories are declared and checked by the runner. If a future
extension needs code, it runs out of process with the same manifest, not in the
Tauri backend. This replaces Urban's `UrbanPlugin`/`PluginManager` as the
extension contract.

### 11.7 Job model

```rust
pub struct Job {
    pub id: JobId,                 // ULID
    pub kind: JobKind,
    pub surface: Surface,          // Normal | Lab | Msf | Tool
    pub project_id: ProjectId,
    pub state: JobState,           // Queued | Running | Succeeded | Failed | Cancelled | Denied
    pub mode: Mode,
    pub scope_hash: String,
    pub target: TargetRef,
    pub params_redacted: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub ended_at: Option<DateTime<Utc>>,
    pub exit: Option<Exit>,
    pub artifacts: Vec<ArtifactId>,
    pub error: Option<JobError>,
}
```

Rules: persist before spawn; a job is addressable by ID for its whole life;
cancellation is idempotent and targets the process group; a crash leaves
`Running` jobs that the supervisor marks `Failed` on next start with a
`recovered` reason; the UI's `Job` store is fed only by events and the API, not
by local timers.

---

## 12. Comparison table

Decision values: **Adopt** (use the idea/contract), **Adapt** (use the shape,
reimplement/fix), **Reject** (do not use), **Defer** (revisit later).

| Urban feature | Crucible surface | Decision | Note |
|---|---|---|---|
| `SessionScope` allowlist | Project scope + CVE/Arsenal/adapter gates | **Adopt** | Typed targets, CIDR, default deny, one gateway |
| `enable_active_attacks` / `legal_warning_shown` | Safety Mode | **Adapt** | Crucible already has a better global mode; remove per-module booleans |
| Event bus + DLQ | Job store + Tauri events | **Adapt** | Persist, sequence, one terminal event; no priority queue |
| `UrbanPlugin`/`PluginManager` | Content packs | **Reject** | In-process arbitrary code, no entry points, untested |
| HAL WiFi/BLE backend factory | Adapter/netns manager | **Reject** | Factory changes hardware; probe is wrong |
| `ProcessManager` (argv/stream/timeout) | Rust Runner + helper | **Reject** | Crucible's runner is already the better implementation |
| Chroot/security hardening | Helper + netns | **Reject** | Parent seccomp, host mounts, no chroot |
| Scheduler/cron | Maintenance jobs | **Defer** | No product need; race and no persistence |
| ResourcePool/radio lock | Adapter lock | **Adapt** | Keep one-owner idea; fix holder bug |
| SQLite schema/WAL/pool | Projects/evidence DB | **Adapt** | Add `foreign_keys=ON`, migrations, encryption |
| Pydantic config + hot reload | Typed settings | **Reject** | Config file is never parsed; two secret systems |
| Structured logging | Logs + redaction | **Adapt** | Keep JSONL/correlation; add rotation/redaction |
| Health/Prometheus | Doctor/diagnostics | **Defer** | Not a daemon; Doctor covers it |
| `HardwareCompatibilityChecker` | Doctor/WiFi matrix | **Adopt** | Schema + remediation; real probes only |
| `detect_interface_capabilities` | WiFi capability matrix | **Reject** | Global phy, AP≠injection, unknown→2.4 GHz |
| WiFi scan (`iw`/airodump) | WiFi scan | **Adapt** | Keep `NetworkInfo`; verify `iw` output; age out cache |
| Monitor/injection auto-switch | netns supervisor | **Reject** | Side effects, no restore, no per-interface mapping |
| Handshake/PMKID capture | WiFi/Handshakes | **Adapt** | Command knowledge; stronger verification; bounded |
| WPS Pixie/PIN | CVE pack/lab | **Adapt** | Intrusive/lab mode, lockout handling, no lock |
| Deauth | WiFi deauth | **Adopt** | Explicit target, bounded count, no broadcast default |
| WPA3 downgrade / FT | CVE pack/lab | **Reject** | Fake success in code and tests |
| Kr00k | CVE pack/lab | **Reject** | Unverified oracle; lab recipe only |
| FragAttacks wrapper | CVE pack/lab | **Reject** | Output heuristic; chipset gate wrong |
| SSID confusion | CVE pack/lab | **Reject** | Detection cannot fire; evil twin unsafe |
| MAC changer/OUI profiles | WiFi MAC | **Adapt** | Locally administered random + restore; no vendor impersonation default |
| Wardrive/GPS/GeoMapper | GeoMac | **Adopt** | Snapshot shape; fix exports and null handling |
| WiGLE/Kismet/KML export | Reports/GeoMac | **Adapt** | Local formats; no auto-upload |
| Fast Pair scanner | BLE | **Adopt** | Parser idea; authoritative model DB |
| WhisperPair tester/exploit | BLE | **Reject** | Write-success false positive; chain broken |
| HFP capture | BLE lab | **Defer** | Privacy-sensitive; lab only |
| KNOB/BIAS checker | BLE | **Defer** | Property read only; needs real design |
| BT HID / HID / ESP32 HCI | Dropped | **Reject** | Out of scope; broken; credential exfiltration |
| Nmap wrapper | Nmap | **Adapt** | XML parser is good; deduplicate; reimplement |
| Nuclei wrapper | Nuclei | **Adapt** | JSONL schema; drain stderr; real timeout |
| Camera enumeration/default creds | Cameradar | **Defer** | External tool; intrusive/lab only |
| MQTT/CoAP suites | None | **Reject** | Fake responses, floods, no scope |
| ExploitRunner | CVE/Arsenal | **Reject** | Executes downloaded code unsandboxed |
| Metasploit RPC/console | Metasploit raw | **Reject** | Auth impossible; Crucible exposes msfconsole |
| Report generator | Reports | **Adapt** | Structure/severity stats; add redaction; fix paths |
| GPG evidence/chain | Evidence bundles | **Adapt** | Hashes/chain; Ed25519; canonical JSON |
| RetentionPolicy | Storage maintenance | **Adopt** | Keep findings; TTL logs/evidence; unknown=keep |
| BinaryManifest | Toolchain/Doctor | **Adapt** | Enforce digests for downloads; record versions |
| MAC anonymiser | Reports | **Adapt** | Per-project key, bare-hex fix, OUI field |
| CLI commands | CLI/agent mode | **Adapt** | Keep `--json`/headless idea; add scope/job |
| Textual TUI | Tauri UI | **Reject** | Desktop product; no TUI surface |
| FastAPI web UI | Tauri IPC | **Reject** | No local web control plane |
| Attack-all fan-out | Batch selected checks | **Reject** | Scope bypass, mass targeting, no job status |
| LLM orchestrator | Teaching hints | **Defer** | Propose-only; redact; no exploit chain |

---

## 13. Tests and fixtures worth adapting

| Urban file/fixture | What it proves | Adaptation for Crucible | Verdict |
|---|---|---|---|
| `tests/test_session_scope.py` | Every allowlist branch and denial message | Port to Rust unit/property tests; add CIDR and MAC case | **Adapt** |
| `tests/test_session_scope_guard.py` | Closed denies / open executes with positive controls | Use for every active path; add guard-coverage test | **Adapt** |
| `tests/test_session_scope_guard_bypass.py` | BLE test and BT HID paths are gated | Use as a checklist of entry points; skip the D-Bus parts | **Adapt** |
| `tests/test_event_contract.py` | Normalizer preserves correlation and maps to `attack.completed` | Replace with event-schema snapshot + seq/terminal-once property | **Adapt** |
| `tests/test_network_module.py` | Nmap target validation and XML error handling | Port the `'; rm -rf /` and invalid-XML cases | **Adapt** |
| `tests/test_stub_implementations.py:37-47` | Hashcat 22000 PMKID parsing | Use the exact line as a parser fixture | **Adapt** |
| `tests/test_stub_implementations.py:50-73` | Kismet XML escaping | Use as a fixture; fix timestamps/schema | **Adapt** |
| `tests/test_stub_implementations.py:75-96` | RFC 2617 Digest vector | Useful if Cameradar evidence needs Digest; otherwise optional | **Adapt** |
| `tests/test_stub_implementations.py:99-106` | FragAttacks frame-count parser | Use only as a parser unit test, not as a vulnerability oracle | **Adapt with caution** |
| `tests/test_concurrency_ordering.py` | Deterministic lock order | Port to the radio/adapter lock; test cancellation and release | **Adapt** |
| `tests/test_hardware_compat.py` | Report shape/remediation | Expand with fake PATH and captured `iw`/`bluetoothctl` fixtures | **Adapt** |
| `tests/test_wifi_module.py` | NetworkInfo, parser happy paths | Keep the dataclass tests; add real output fixtures | **Adapt** |
| `tests/test_sprints_new.py` | Fake WPA3/FT success | **Do not adapt**; it certifies fiction | **Reject** |
| `tests/test_e2e.py` | hwsim + subprocess mocks | **Do not adapt**; wrong kwargs/attributes, root modprobe | **Reject** |
| `tests/test_tui_phase10.py` | TUI mount and default-deny | **Do not adapt**; TUI is out of scope; keep only the default-deny idea | **Reject** |
| `tests/test_plugin_manager.py` | Private-map load | **Do not adapt**; entry points are untested | **Reject** |
| `config/device_quirks.json` | Per-model exploit quirks | **Do not adapt the data**; use an authoritative signed model DB | **Reject data** |
| `config/env.example`, `urban-hack-sentinel.service` | Deployment examples | **Do not adapt**; stale shell wrapper and paths | **Reject** |

Additional fixtures to build (not in Urban):

- A captured `iw dev <if> scan` text output and a `iw phy` output for two
  different phys, with expected capability reports.
- A fake `PATH` containing stub binaries that return controlled versions and
  exit codes, so Doctor tests never touch the host.
- A real airodump CSV with an SSID containing a comma and a hidden SSID.
- A `.22000` file with a PMKID line and an EAPOL line, plus a patched/empty
  control.
- A Kismet netxml expected output checked against the Kismet schema, not just
  XML well-formedness.
- A job/event transcript fixture that asserts seq monotonicity and exactly one
  terminal event.
- A fake clock for retention.

---

## 14. Attribution and licensing notes

1. **MIT is compatible with GPL-3.0.** Urban's MIT-declared code can be
   incorporated into Crucible; the combined distribution is GPL-3.0. Retain the
   MIT copyright and permission notice for the incorporated portions.
2. **Urban has no `LICENSE` file.** The declaration exists only in
   `README.md:4` and `pyproject.toml:10`. Ask the owner to add the MIT text to
   Urban, or record a written permission/relicensing statement in Crucible.
   Without the permission text, the MIT grant is ambiguous.
3. **Treat provenance as mixed.** Urban's own `INTEGRATION_ANALYSIS.md` says it
   ports WPair (Apache-2.0) and Stryker (GPL-3.0); `fastpair.py:98` cites
   Android/WPair. Do not assume every file is clean MIT. Reimplement the
   BLE/HID/camera/TUI portions from primary sources, or carry the original
   Apache-2.0/GPL-3.0 notices.
4. **Crucible is already GPL-3.0** via StrykerOSS (`ATTRIBUTION.md`). The GPL
   side is compatible; the Apache-2.0 side needs a NOTICE and patent clause if
   any WPair-derived code is copied. The safest path is a clean reimplementation
   for those parts.
5. **What to add:**
   - `LICENSES/MIT-urban-hack-sentinel.txt` with the standard MIT text and the
     copyright line.
   - A "Design references" section in `THIRD-PARTY-NOTICES.md` naming Urban,
     the commit, the license, and the specific files/fixtures reused.
   - A provenance note in `research/upstream/urban-hack-sentinel/README.md`.
   - SPDX headers in any ported test fixture or code file.
   - A line in `ATTRIBUTION.md` that Urban is a design reference, not a runtime
     dependency, and that the upstream name is used only for provenance.
6. **Copyright line.** The git history contains `the repository owner`
   (`andremsantos06@duck.com`), `Andreas_Catarinus`
   (`maintainer@example.invalid`), and `Remediation Agent`. Ask the owner which
   legal name to assert. Suggested pending confirmation:
   `Copyright (c) 2025-2026 Urban Hack Sentinel contributors and contributors`.
7. **No endorsement.** Do not use the Urban name or logo in Crucible's UI.
   Crucible's `ATTRIBUTION.md` already says upstream names are provenance-only;
   apply the same rule here.
8. **Warranty.** MIT is "AS IS"; no warranty. Do not imply Urban's authors
   support Crucible.

---

## 15. Suggested sequencing

If Crucible adopts only three things first, take **scope**, **job/event**, and
**capability report** in M0. They are the contracts every later module depends
on, and they are the areas where Urban's failures are most instructive.

- **M0:** `SessionScope` + default-deny gateway; `Job` store + typed events;
  capability/check schema with fake-PATH Doctor tests.
- **M1:** tool manifest + dry-run plan + radio lock; evidence manifest and hash
  chain.
- **M2:** retention for logs/evidence; export fixtures (WiGLE/Kismet/KML);
  teaching result card.
- **M3:** content registry, Fast Pair model lookup, and the BLE passive path.

Do not port the Python engine, the API, the plugin manager, the chroot stack,
or the attack-all feature. Use Urban for its contracts, its failure modes, and
its domain notes; build Crucible's execution and safety boundaries in Rust
where they can be tested without a radio.
