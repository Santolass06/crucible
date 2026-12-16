# Sprint 10 — M4B rootless Podman lab foundation and pilots

Status: implemented, gate-green (proof in `docs/proof/sprint-10-lab.md`)
Mode: gate-driven; backend and proof first, UI last

## Goal

Ship the local disposable lab foundation: an embedded concept-first catalog
with recommended paths, a rootless Podman runner with internal networks,
loopback-only ports, cgroup limits, target guard, image digest approval,
orphan cleanup, reset/replay and an embedded target shell, plus eleven lab
content entries: the three live-proven pilots (reflected XSS, SQL injection,
stack overflow) and the eight Tier 1 CVE labs (Log4Shell, Spring4Shell,
PHP2Shell, Vite browser-external, React2Shell, Jenkins CLI file read,
Shellshock, vsftpd backdoor). The lab remains a separate surface from Safety
Mode.

## Scope

- Content `content/lab/<slug>/` schema `crucible.lab/v1` (`lab.json`,
  `README.md`, `patch.md`, `detect.md`, `expected.json`,
  `exploit/exploit.py`, `target/Containerfile`, optional target files) and
  `content/lab/catalog.json` `crucible.lab-catalog/v1` with recommended paths.
  Eleven labs embedded in `lab_content.rs`; each manifest declares target
  kind (pinned image or build from a pinned base), internal network/egress
  deny/loopback publish/DNS off, CPU/memory (no swap)/PID/nofile/tmpfs/runtime
  limits, attacker image/command/limits, destructive class/warning, licences,
  required tests T1–T7 and an expected marker/patched/reset contract. Lab
  content guard rejects unsafe networks, unpinned images, missing warnings,
  missing required tests, missing exploit target guards and CC BY-NC-SA
  content in the GPL app.
- `lab_content.rs` validates every manifest/expected file and catalog path;
  `entry_from_manifest` hides wrong-arch or insufficient-budget labs and
  marks missing/outdated Podman with a requirement.
- `lab.rs` rootless Podman runner: trusted podman resolution, architecture and
  75% CPU/RAM budget validation, limit overrides between manifest minimum and
  host budget, pinned digest images (`--pull=never`; explicit confirmed pull
  matches the manifest digest and persists `lab_images`), local variant builds
  in a private 0600 scratch context with `--no-cache --pull=never`.
- Network and isolation: per-session `podman network create --internal
  --disable-dns --subnet 10.42.<n>.0/24` skipping host routes; target run with
  `--cap-drop ALL --security-opt no-new-privileges --sysctl
  net.ipv4.ip_unprivileged_port_start=0` (container netns only),
  `--cpus`, equal `--memory`/`--memory-swap`, `--pids-limit`, `--ulimit
  nofile`, size-capped `/tmp` tmpfs and `--publish 127.0.0.1::<port>`;
  `podman inspect` guard verifying network, caps/security options, limits, no
  mounts/devices and loopback-only port bindings; rootless-netns nft table
  dropping link-local egress and any network gateway; health polling for
  `http`/`tcp` under one deadline (no fixed sleeps).
- Target guard: `validate_lab_target` rejects public addresses, host
  interfaces/IPs, default gateway, loopback and targets outside the session
  subnet; exploit scripts repeat an env token/CIDR guard and run only in an
  ephemeral attacker container on the still-isolated lab network with `--rm`,
  dropped caps, limits and env target IP/port; no host execution of exploits.
- Lifecycle: start/stop (preserves state)/restart (same port)/reset (containers
  by session label, network, volumes, nft table, published port verified gone;
  idempotent)/replay (hard reset, fresh session/run id, `replayed_from`, old
  record kept and marked replayed); orphan cleanup by labels plus stale session
  marking, best-effort at startup and on demand; embedded target shell through
  `TerminalManager::open_program` with `podman exec -it <session container>`;
  bounded transcript, progress checklist and isolation probe.
- Storage schema v8 adds `lab_sessions` and `lab_images` with validation,
  retention caps and a v7→v8 migration preserving existing rows.
- UI: lazy `LabPage` chunk with host/runtime summary, recommended paths,
  catalog filters, destructive badges, image digest review/approval/pull,
  vulnerable and patched start controls, workbench lifecycle/exploit/isolation/
  shell/transcript/progress, code viewer (exploit beside briefing/patch/detect/
  target), session history review and replay; App wiring refreshes Lab sessions
  on project change and keeps the MSF lab profile entry.
- Guards: `check_lab_content` validates content and embedding; `check_lab_wiring`
  forbids Safety Mode gating in lab backend/content and requires isolation,
  no-silent-pull, no-cache, sysctl, target guard, cleanup and health-poll
  tokens; self-tests mutate content and wiring.

## Non-goals

- Tier 2/3 CVE labs, remaining concept labs and `.crucible` package
  authoring/import/export/signatures (M5B).
- VM/radio tier and QEMU/libvirt (optional M6).
- Live exploit execution for every Tier 1 CVE lab on the reference host; the
  three pilots, PHP2Shell start/cgroup containment, image pull approval and
  runner isolation are proven live, while the other Tier 1 images are pinned
  content with explicit residuals.
- Host-integrated/advanced labs; the default guard refuses all advanced flags.

## Contracts

- Lab runner argv is fixed and argv-only; no shell on the host; target images
  are pinned by digest or built from a pinned base; no silent pull; no host
  mounts, Docker/Podman socket, privileged flag, host network or added
  capabilities.
- Safety Mode has no gate in `lab.rs`/`lab_content.rs`; lab destructive classes
  and warnings are separate from the global normal-app Safety Mode.
- Every target/attacker container gets cgroup limits and no-new-privileges;
  reset destroys target state, network, volumes and ports; replay never deletes
  the earlier session record/transcript.
- Exploit scripts refuse targets outside the current `10.42.0.0/16` lab subnet
  and a missing/malformed lab token; the runner only accepts the session
  container IP inside the session subnet.

## Proof

- Gate: `scripts/test.sh` green — **329 Rust + 194 frontend = 523 tests**
  (12 Rust ignored); guards self-test/guards, ESLint `--max-warnings 0`,
  Vitest, Vite build (main chunk 499.81 kB below the 500 kB warning threshold,
  lazy `LabPage` 23.34 kB, shared terminal chunk 334.54 kB), Rust fmt, clippy
  `-D warnings`, Rust tests and local Lean models. Release build
  `npx tauri build --no-bundle` warning-free in 168,586 ms (binary 10,727,656
  bytes, SHA-256
  `8a242462899965973b96d0ee50a28c44936d9521a136f0c996ba940c8cc71a85`);
  see `docs/proof/sprint-10-lab.md`.
- Rust: content validation/embedding/catalog; target guard; global budget
  limits; parsers; fake-podman full lifecycle; image digest plans; schema
  v7→v8 migration; live ignored proofs (serial `--test-threads=1`, 7 passed in
  84.19 s) for reflected XSS, SQL injection, stack overflow (vulnerable
  exploit, patched control holds, isolation probe, reset), target shell PTY,
  PHP2Shell start (503 ms) and cgroup memory-hog containment (`exit 137`,
  `memory.events oom 1 / oom_kill 1`, container kept running; host
  MemAvailable min 7,360 MB of 15,622 MB, max load 13.47 on 12 CPUs), orphan
  cleanup.
- Frontend: lab model tests and LabPage tests for catalog/paths/filters,
  destructive badges, digest review/pull, start/exploit/isolation/shell/reset/
  replay actions, code viewer tabs, isolation report, session history,
  cross-lab active-session filtering and runtime-missing state; lazy LabPage
  chunk keeps main bundle below 500 kB.
- CI: run 49867183672 green in 4m53s on code/proof commit `7f175e3`.
- Real app: headless Sway release proof in `docs/proof/sprint-10-lab.md` with
  screenshots `docs/screenshots/m4b-lab-catalog.png`,
  `m4b-lab-image-review.png`, `m4b-lab-workbench.png`,
  `m4b-lab-replay.png` and `m4b-lab-shell.png`; image approval/pull, vulnerable
  exploit, isolation, shell transcript, persistence marker removed on reset,
  patched control held and replay.

## Residual

- Tier 1 CVE images/exploits beyond PHP2Shell start/cgroup containment are not
  pulled or exercised live on the reference host; content is pinned/guarded,
  and patched recipes without a published pinned fixed image are explicit.
- Advanced local-lab host-integration switch, package signing/import/export,
  Tier 2/3 labs and VM tier remain M5B/M6.
- Full diff mutation testing remains blocked by Tauri rebuild cost; Lean models
  still run locally and skip in CI. The 100x/zero-bug proof was rerun after
  Sprint 10 at the end of `plan/limits.md`.
- `jq`/host proofs are manual; CI runs fake-podman tests only.
