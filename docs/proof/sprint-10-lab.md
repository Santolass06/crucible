# Sprint 10 (M4B) proof — rootless Podman lab foundation and pilots

Date: 2026-12-16. Code: Sprint 10 working tree; release binary and screenshots
captured on the Arch/Omarchy reference host with rootless Podman 6.2.1
(systemd cgroups, 12 CPUs, 15,622 MB RAM visible in the host meminfo at proof
time). The lab plane uses rootless Podman only; no host root helper is
involved. CI runs the fake-podman/parser/guard suite; the live Podman tests are
explicit `#[ignore]` proofs run on the reference host.

## Live backend proofs (`cargo test --lib lab::tests::live_podman -- --ignored --nocapture`)

All live tests use the real `lab.rs` runner (`start_lab_inner`, `run_exploit`,
`probe_isolation`, `reset_session_inner`, `cleanup_orphans`) against real
rootless Podman and pinned local images:

- Final gate: `scripts/test.sh` green — 329 Rust + 194 frontend = 523 tests
  (12 Rust ignored); guards self-test/guards, ESLint `--max-warnings 0`,
  Vitest, Vite build, Rust fmt, clippy `-D warnings`, Rust tests and local Lean
  models all passed. CI run 49867183672 is green in 4m53s on `7f175e3`.
- Pinned images pulled for the proof: `docker.io/library/python@sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8`
  (pilots base/attacker), `docker.io/library/gcc@sha256:5e927c284bf55a7dc796262e311a0703344f62f41f5621eb56843111b1d37e15`
  (stack-overflow build), `docker.io/library/php@sha256:60111400ff77bdc44fa79b4f072afe49a42abba71e0846ad496be4761dc9c11a`
  (PHP2Shell target). The separate publicly published shellshock digest
  `docker.io/vulhub/bash@sha256:1ee787c9df082795ce4dce11bdc1dc04a69bda3dbf9ba104b342873e448a1332`
  was pulled from the real Lab UI after digest review (below).
- **Reflected XSS pilot:** vulnerable target built from the pinned Python base
  with `--no-cache --pull=never`, started on a `10.42.100.0/24` internal
  network with a loopback-only ephemeral port; attacker container ran the
  guarded exploit and produced `CRUCIBLE_XSS_MARKER` (`result=exploited`, one
  attempt). Isolation probe printed `gateway=blocked`, `public=blocked`,
  `metadata=blocked`, `dns=blocked`, `caps=dropped` and the report verified
  loopback publish, memory/PIDs limits, no host mounts/Podman socket, no
  privileged/host network. Reset removed the container, network, volumes and
  port. Patched control (same Containerfile with `VARIANT=patched`) stayed
  healthy and marker absent after 2 attempts (`result=patched_held`). Test
  duration on first build run: 27.71 s.
- **SQL injection pilot:** same round trip passed on the vulnerable and patched
  targets with its own marker `CRUCIBLE_SQLI_MARKER`, isolation probe and reset
  checks (`live_podman_sql_injection_vulnerable_patched_isolation_and_reset`).
- **Stack overflow pilot:** the multi-stage static C target built from the
  pinned `gcc` base and `scratch` runtime; vulnerable exploit overflowed
  `name[32]` into `role` and printed `CRUCIBLE_STACK_MARKER`; patched target
  bounded the copy and the marker stayed absent; isolation probe and reset
  passed (`live_podman_stack_overflow_vulnerable_patched_isolation_and_reset`,
  11.09 s on a clean run).
- **Target shell PTY:** `TerminalManager::open_program` ran `podman exec -it
  <session container> /bin/sh`; typing `echo CRUCIBLE_PTY_OK` and exiting
  returned the marker through the terminal transcript
  (`live_podman_target_shell_pty_runs_inside_the_container`, 6.03 s).
- **Destructive PHP2Shell containment:** `php:8.4.26-apache` target started in
  503 ms (well under the 180 s T1 limit) with 512 MB memory (no swap), 1 CPU,
  128 PIDs. A 1 GiB allocation forced by `podman exec ... php -d
  memory_limit=-1 -r ...` was killed by the cgroup: exec exit code 137, target
  container still running, cgroup `memory.events` showed `max 194`, `oom 1`,
  `oom_kill 1`. Host watch: minimum `MemAvailable` 7,360 MB of 15,622 MB
  (above 10%), maximum 1-minute load 13.47 on 12 CPUs (below 4×vCPU). Reset
  removed all resources.
  (`live_podman_php2shell_starts_and_cgroups_contain_a_memory_hog`; final
  serial live suite: 7 tests passed in 84.19 s with `--test-threads=1`, because
  the orphan-cleanup test intentionally sweeps all `crucible.lab=1` labels).
- **Orphan cleanup:** after a session was left running, `cleanup_orphans`
  removed 1 container and 1 network, marked 1 stale session `reset`, verified
  the port closed and the network gone (`live_podman_orphan_cleanup_removes_leftover_resources_and_marks_sessions`,
  9.55 s).

## Defects found and fixed during the sprint

1. **`--build-arg` cache stale variant:** without `--no-cache`, the local
   build reused the cached `ENV VARIANT` layer from the vulnerable image, so
   running the "patched" control actually executed the vulnerable app
   (`marker_present=true`). Fixed by passing `--no-cache` on every lab build
   and locked by the guard token plus the live patched-control assertions.
2. **Low container port under `--cap-drop ALL`:** `php:8.4.26-apache` failed
   to bind port 80 (`Permission denied`) after dropping all capabilities. Fixed
   by setting `--sysctl net.ipv4.ip_unprivileged_port_start=0` inside the
   disposable container network namespace only, preserving `--cap-drop ALL`;
   live PHP2Shell start verified. The guard requires the sysctl token.
3. **Rootless internal network with `--disable-dns`:** the first container
   receives `10.42.<n>.1` and the bridge has no IPv4 gateway; rejecting
   `.1` as a gateway broke the first target, and dropping `.1` in nft would
   drop the target. Fixed by accepting network hosts except network/broadcast
   and adding an nft rule for link-local plus any gateway discovered from
   `podman network inspect` only when it differs. Live isolation probe and
   pilots verify.
4. **Switching labs kept another lab's active session in the workbench:** during
   the real-app proof, selecting Shellshock still showed the reflected-XSS
   workbench because `activeSessionId` is project-scoped. Fixed by showing the
   workbench only when the active session belongs to the selected lab (the
   history still lists every session and selecting one loads its lab); locked by
   `does not show another lab's active session in the workbench`.
5. **Subnet conflict retry wording:** `podman network create` reports an
   occupied subnet as "already used"; the retry only matched "already
   exists/overlap/conflict". Added `network_conflict_message` and the test
   `network_conflict_messages_trigger_a_subnet_retry`.

## Real app proof (headless Sway release binary)

Environment: release binary in headless Sway at 1500x1800 with
`XDG_CONFIG_HOME/XDG_DATA_HOME/XDG_STATE_HOME/XDG_CACHE_HOME` under
`/tmp/crucible-s10-state`, Safety Mode Safe, terms accepted, real rootless
Podman 6.2.1 and a real project database. No fake podman or fake binaries were
used. Screenshots copied to `docs/screenshots/`:

- `m4b-lab-catalog.png` — Lab header, Safety Mode separation, host/runtime
  summary, recommended paths, and the 11-lab catalog with destructive badges
  (PHP2Shell availability, execution labs, secret-read Jenkins) and pinned
  build/image labels.
- `m4b-lab-image-review.png` — Shellshock image plan before approval:
  `Needs approval`, pinned `vulhub/bash@sha256:1ee787c9...` digest, reviewed
  checkbox and `Approve & pull`; patched control shows no pinned image and the
  rebuild recipe note; attacker shows Local.
- `m4b-lab-workbench.png` — Workbench with session `lab-1a27fe7413e-0`, run id,
  loopback target `127.0.0.1:38227`, lab IP `10.42.100.1` in
  `10.42.100.0/24`, limits 0.5 CPU/192 MB/128 PIDs/600 s, internal network,
  progress checklist and lifecycle buttons.
- `m4b-lab-replay.png` — replayed patched session with Replay-of link, run id,
  refreshed progress and transcript section.
- `m4b-lab-shell.png` — embedded target shell (`podman exec -it` inside the
  disposable target container) with `/app #` prompt and saved transcript.

Interaction log (OCR/coordinates on the real window, then verified against the
app database and Podman):

1. Opened Lab from the sidebar: 11 labs and 3 paths rendered; selecting
   Reflected XSS loaded its manifest, image plans and action buttons. Start
   buttons were disabled until the local image plan allowed start (the Python
   base was already local; no pull occurred).
2. Clicked **Start vulnerable target**: Podman built the vulnerable image from
   the pinned Python base with `--no-cache --pull=never`, created the internal
   network `crucible-lab-reflected-xss-201a2adeacd41af`, started the container
   on `127.0.0.1:38227` and inserted session `lab-1a27fe7413e-0`
   (`running`, `vulnerable`, target IP `10.42.100.1`).
3. Clicked **Run exploit**: attacker container ran the guarded exploit;
   session result became `exploited` with detail “vulnerable target produced
   the expected marker after 1 attempt(s)”.
4. Clicked **Verify isolation**: progress `isolationChecked=true`; the probe
   reported gateway/public/metadata/DNS blocked and capabilities dropped, with
   loopback publish, memory/PID limits and no host mounts/socket/privileged/
   host network.
5. Clicked **Open target shell**: `/app #` prompt appeared in the embedded
   terminal; typed input and shell errors were saved with **Save transcript**
   (613 bytes kept in the session record). A marker file
   `CRUCIBLE_PERSIST` was written as `/tmp/crucible-persist-marker` inside the
   target container and read back through `podman exec` before reset.
6. Clicked **Reset**: session status became `reset`, `reset_at` set, result and
   transcript kept, progress `reset=true`; `podman ps -a` and
   `podman network ls` with `label=crucible.lab=1` were empty, port 38227
   refused connections, and the container (with its marker file) was gone.
7. Clicked **Start patched control**, then **Run exploit**: session
   `lab-1a27fee5ad2-2` (`patched`, port 38925) finished `patched_held` with
   detail “patched control stayed healthy and the marker was absent after 2
   attempt(s)”; transcript recorded the exploit section and progress
   `patchedControl=true`.
8. Clicked **Replay**: new session `lab-1a27ff0a098-4` (`patched`, running,
   port 40403, run id `lab-run-1a27ff0a098-5`, `replayed_from`
   `lab-1a27fee5ad2-2`); previous session became `replayed` with its
   `patched_held` result and 507-byte transcript kept.
9. Selected Shellshock, reviewed the pinned digest, ticked “I reviewed the
   pinned digest and approve this pull” and clicked **Approve & pull**:
   `lab_images` recorded
   `docker.io/vulhub/bash@sha256:1ee787c9df082795ce4dce11bdc1dc04a69bda3dbf9ba104b342873e448a1332`
   with the matching digest; `podman image exists` returned 0 and the UI
   changed to “Pinned image is local”. No shellshock target was started or
   claimed exploited.

Final release build after the last UI filter and subnet-retry test:
`npx tauri build --no-bundle` completed in 168,586 ms with 0 warning/error
matches, producing `src-tauri/target/release/crucible` 10,727,656 bytes,
SHA-256 `8a242462899965973b96d0ee50a28c44936d9521a136f0c996ba940c8cc71a85`,
and `crucible-helper` 2,977,768 bytes,
SHA-256 `67b09d3caa5f2871fffad94acfbee7846ccab91fe463b5cbe332eb94dd0893ff`.
A fresh-state smoke on that final binary repeated: open Lab, select Reflected
XSS, start vulnerable target (`lab-1a280030065-0`, port 33081), Run exploit
`exploited` after 1 attempt, Verify isolation `isolationChecked=true` with
Isolation report rendered, then Reset: session status `reset`, `reset_at` set,
`podman ps -a`/`podman network ls` label queries empty, and port 33081 refused.
The frontend main chunk was 499.81 kB (under the 500 kB Vite warning
threshold), lazy `LabPage` 23.34 kB and shared terminal chunk 334.54 kB.

## Residual

- Tier 1 CVE images beyond PHP2Shell are pinned content; their real exploits
  were not exercised live on the reference host (Log4Shell, Spring4Shell, Vite
  browser-external, React2Shell, Jenkins CLI file read, Shellshock, vsftpd).
  Shellshock's published image was pulled from the Lab UI to prove the
  digest-review/approval path; its exploit was not claimed live. Spring4Shell,
  React2Shell and Shellshock have `patchedRecipe` (`patch.md`) instead of a
  published pinned patched image, and the UI refuses patched start with an
  explicit note. Vite and vsftpd build recipes are content/build definitions
  that were not built live.
- `.crucible` lab package authoring/import/export/signature, advanced
  host-integrated lab switch, Tier 2/3 labs and VM tier remain M5B/M6.
- Full diff mutation report still blocked by Tauri rebuild cost; Lean models
  run locally and skip in CI.
