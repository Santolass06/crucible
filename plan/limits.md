# Limits: what "100x faster", "100x safer" and "zero bugs" can and cannot mean

This document records the measured limits of the M0 codebase. It exists so the
next sprint starts from evidence, not from a slogan.

Measurements were taken on the reference host with the release profile and five
samples per command (`scripts/bench.sh`). The host inventory stays private; the
numbers below are the medians.

## Measured result

| Command | Before | After | Change |
|---|---:|---:|---:|
| `settings.get` | 0.0000 ms | 0.0000 ms | unchanged |
| `tools.detect_all` | 1001.799 ms | 10.789-11.441 ms | 87.6-92.8x faster |
| `adapters.collect` | 1.359 ms | 1.279 ms | 1.06x faster |
| `doctor.build_report` | 1030.949 ms | 11.535-13.391 ms | 77.0-89.4x faster |
| `airodump-ng --help` probe | 1001.454 ms | 0.813 ms | 1231x faster |
| first painted frame | about 1.4-1.6 s | 347-629 ms | about 3x |

The old 1 s cost was not the tool. `capture_argv` forced `LC_ALL=C`;
`airodump-ng` then waited one second before printing. `C.UTF-8` keeps the output
deterministic without the wait. The same probe also returned the wrong version,
`"0m"`, because the ANSI escape sequence was parsed as a version token. Both
defects are now covered by tests.

The boot path used to invoke `list_tools`, `list_adapters` and `doctor`
concurrently. `doctor` repeated the tool probes and the adapter scan, so every
boot performed seven duplicate external process launches. The UI now invokes
`doctor` once; the duplicate commands were removed. The remaining Doctor floor
is the slowest installed version probe, `bettercap`, at 10.1-14.5 ms.

### Warm path

The first call must still spawn the version probes. Later calls hit a version
cache keyed by the binary path, inode, size and modification time, with a
five-minute TTL. A changed binary invalidates its entry.

| Warm path | Old cold | New warm | Change |
|---|---:|---:|---:|
| `tools.detect_all` | 1001.799 ms | 0.071 ms | about 14,000x |
| `doctor.build_report` | 1030.949 ms | 1.288 ms | about 800x |

The cache is in-memory, so the first launch after a reboot is still cold. The
cold numbers above are the honest boot numbers; the warm numbers are what a
refresh or a second run costs.

### Test throughput

The fast loop (`scripts/test-fast.sh`) went from 20.4 s to 1.3-1.8 s. The full
gate (`scripts/test.sh`) is about 4.2 s warm. The 20 s was not test execution:
`cargo test` was launched as a background shell job, so SIGINT was ignored in
the test process and the cancellation tests waited four times for the 5 s
SIGINT patience before SIGKILL. Running the tests with a default SIGINT
disposition removed the artifact. The Rust tests themselves run in about
0.03 s; Vitest in about 0.7 s. Build, type-check, lint and clippy dominate.

A 100x test-runtime number is not meaningful: the tests already execute in
milliseconds, and 100x wall-clock on the gate would require compiling and
type-checking 100x faster. The achievable win is the fast inner loop above and
parallel frontend/Lean work around the Rust gate.

## Sprint 2 components (measured 2026-12-14)

| Component | Before | After | Change |
|---|---:|---:|---:|
| `list_jobs` (10k jobs, 50 rows) | 3.7 ms (SQL scan) | 0.14 ms | ~27x |
| job log tail (8 MB log, 100 lines) | 3.8 ms full read | 0.06 ms | ~67x |
| terminal open + close | 1.26 ms | 1.26 ms | fixed process/PTY cost |
| FTS search (10k jobs) | 3.1 ms | 3.1 ms | index-bound |
| full gate | 3.5 s | 3.5 s | compile/lint-bound |
| fast loop | 1.7 s | 1.7 s | build/lint-bound |
| frontend initial JS | 311 kB | 311 kB | xterm split into a 342 kB lazy chunk |

`list_jobs` gained `jobs(started_at DESC)` and
`jobs(project_id, started_at DESC)` indexes. Log tail reads only a 64 KiB
window (adaptive to 1 MiB) instead of the whole file. JSONL writes flush in
64 KiB blocks, not per event. The React job console batches lines per animation
frame instead of re-rendering per line; the terminal page is a lazy chunk.

A 100x target across every component is not reachable: terminal open/close is
a fork/exec plus PTY setup (measured 1.26 ms, so 100x would be 12.6 us), SQLite
FTS search is index-bound (3.1 ms), and the gate is dominated by compiler,
linter and build work. The tail path does exceed 100x on logs larger than 8 MB;
the 8 MB case measured 67x. These are floors, not missing optimizations.

### Security fixes in this pass

- job logs have a 32 MiB quota and a truncation marker; text export is capped
  at 8 MiB; search queries are capped at 512 characters;
- terminal close kills the whole `/proc` descendant tree, not just the shell
  PID; a HUP-ignoring background child test proves it;
- paste normalizes newlines, strips C0 controls, uses xterm bracketed paste,
  and confirms multi-line paste;
- storage/report directories reject symlinks, require current-user ownership
  and no group/world write, and existing directories are tightened to 0700;
  job logs use `create_new`, exports are written to a 0600 temp file then
  renamed;
- Nmap policy is enforced in `run_job`, not only in the UI: `--`, `--resume`,
  target-list flags, scripts/datadir, raw/output flags and root-only scans are
  rejected; non-root profiles still pass;
- FTS does not index known secret flags (`hydra -p`, `--password`, tokens,
  script args); a test searches for the secret and gets no hit;
- job persistence is ordered before the UI exit event; fast jobs reload their
  log and DB status after `run_job` returns;
- a pending `terminal_open` on page unmount is closed instead of leaking a
  session;
- log tail handles a UTF-8 window boundary and no longer drops a complete line.

The honest guarantee remains "zero known failing checks at this commit", not
"zero bugs for all inputs". This pass found and fixed eight real issues that the
previous gate did not cover (quota, tree kill, paste, directory trust, Nmap
backend policy, secret indexing, UTF-8 tail, pending session leak). The proof
of impossibility is unchanged: Rice, undecidable equivalence and the unverified
TCB.

## Claim 1: a 100x total speedup is impossible

Amdahl's law gives the ceiling:

```
S(n) = 1 / ((1 - p) + p / n)
```

where `p` is the fraction of total time that can be optimized. As `n` grows,
`S` approaches `1 / (1 - p)`. If `F` is fixed cost and `A` is app cost, the
maximum is `1 + A / F`.

For startup, `F` is window creation, WebKitGTK process startup, HTML/CSS/JS
parse and React mount. Measured window mapping alone is 110-158 ms; first
content is 347-629 ms. The old app-side boot cost was about 1.03 s, so the old
total was about 1.4-1.6 s. A 100x improvement would require a total of 14-16 ms,
which is less than the time needed to map the window, before any Crucible code
runs. No amount of Rust or React optimization can remove that cost.

For Doctor, the external floor is 10.1-14.5 ms for `bettercap`; the 100x target
from 1030.9 ms is 10.3 ms. The measured floor already exceeds the target. A 100x
number is reachable only by changing what is measured, for example by removing
version probes from the critical path. That is a product decision, not a code
optimization. The current choice keeps versions and accepts 77-89x.

For an Nmap scan, app-side launch cost is roughly 2-4 ms. Nmap runtime and
network latency are seconds. Even reducing the app cost to zero changes the
scan by less than 0.1%.

Conclusion: "100x faster" is not a property of this code. It is a property of a
specific workload and baseline. The code is now within 10-15% of the external
floor on the hot path, and the remaining gap is a process outside Crucible.

## Claim 2: "100x safer" is undefined

Security is a partial order over properties, not a scalar. There is no standard
ratio-scale metric in which "100x safer" is meaningful. CVSS and risk scores are
context-dependent and ordinal or interval at best; multiplying them by 100 does
not describe a real system.

The trusted computing base includes the Linux kernel, WebKitGTK, GTK, Rust
std, Tauri and every external tool. This repository does not verify any of them.
A bug in the kernel, the webview or a tool can bypass app-level controls. A
proof of 100x safety would require verifying or replacing that stack, which is
not feasible for a desktop workbench.

The product also intentionally executes offensive tools with untrusted output.
That capability is the product. Removing it would be safer and useless. The
honest goal is to minimize the attack surface and prove specific invariants, not
to attach a multiplier to the word "safe".

What this pass did instead:

- removed the helper's generic `run` verb and its 14-binary allowlist; the
  privileged binary now accepts only `self-check`, so there is no root argv
  gateway to exploit with `nmap --script` or `msfconsole -r`;
- removed the unused `opener` plugin and its `opener:default` capability;
- replaced `csp: null` with a strict production and development CSP;
- scrubbed child environments (`PATH`, `LC_ALL`, `TERM`, `HOME` only) and
  resolved tools through an owner/mode check;
- bounded child output by bytes, lines and concurrency;
- made settings files `0600` and their directory `0700`, and rejected
  group/world-writable directories and oversized files;
- denied `unsafe` in the crate and kept `clippy::unwrap_used`/`expect_used`
  denied outside tests.

Each item has a test or a guard. None of them is "100x"; they are categorical
reductions that remove whole classes of failure.

## Claim 3: zero bugs is undecidable

Rice's theorem: for any non-trivial semantic property `P` of partial computable
functions, the set `{ e | P(phi_e) }` is undecidable. "Program `e` is correct for
all inputs with respect to specification `S`" is such a property: some programs
satisfy it and some do not. Therefore no algorithm can decide bug-freedom for
arbitrary code.

Testing is a finite sample. Dijkstra's formulation still holds: testing shows
the presence of bugs, not their absence. A test suite can cover every branch and
still miss an input, a platform difference, a compiler bug or a specification
error. Formal verification moves the problem: it proves a model against a
specification, and the specification, the model-to-code link and the TCB remain
assumptions.

This is not theoretical for this repository. The hardening pass found four real
defects that the previous gate did not catch:

| Defect | How it was found | Regression check |
|---|---|---|
| `LC_ALL=C` made `airodump-ng` sleep 1 s | release benchmark | scrubbed-environment test |
| ANSI escape parsed as version `"0m"` | per-tool benchmark | ANSI version test |
| unbounded line buffer in the runner | security audit | 200 KB single-line test |
| helper output truncated by characters, not bytes | security audit | generic runner removed; byte caps tested |

The honest guarantee is "zero known failing checks at this commit", not "zero
bugs for all inputs". That is why the gate includes tests, guards, Lean models,
mutation (when the tooling works) and real-window screenshots.

## Claim 4: zero warnings is achievable

Warnings are a property of a fixed toolchain. The gate enforces:

- `cargo clippy --all-targets --all-features -- -D warnings`
- `eslint . --max-warnings 0`
- `tsc` through `npm run build`
- `cargo fmt --check`

This is a process guarantee, not a theorem. A new compiler or ESLint release can
introduce a new lint. Pinning the toolchain, or fixing the new lint, keeps the
guarantee.

## What is guaranteed instead

- Doctor budget: 50 ms cold (measured 11.5-13.4 ms) and 5 ms warm (measured 1.3 ms).
- Startup budget: first content under 700 ms (measured 347-629 ms depending on
  instrumentation).
- No unbounded child output: 64 KiB per captured stream, 64 KiB per runner line,
  at most four concurrent jobs, 256 arguments and 64 KiB total argv.
- Strict CSP; no opener plugin; no generic privileged runner; no `unsafe`.
- Settings at `0600` in a `0700` directory owned by the current user.
- Every known defect above has a test that fails without the fix.

## Residual risks

- WebKitGTK, GTK, the kernel and external tools are outside this repository's
  proof boundary.
- User-level code execution through a chosen tool is by design. The privileged
  boundary is the helper, and the helper no longer runs arbitrary tools.
- A content-driven argv policy is still required before the CVE pack executes
  downloaded content. M0 has no CVE content.
- Future privileged verbs must be purpose-built and tested; do not reintroduce a
  generic `run`.
- A tool that calls `setsid` can escape the runner's process-group cancel. The
  runner records this as a known limitation until a pidfd-based sweep lands.
- A chatty tool can still emit one IPC event per line. The UI caps display at
  2,000 lines; batching and a per-job ring buffer are a follow-up.
- Tauri `freezePrototype` is disabled because xterm 6 writes to its key enum at
  module load and WebKit rejects that when prototypes are frozen. Strict CSP,
  no remote content and React text rendering remain the boundary.
- `which` still honors `PATH` before the owner/mode check. A same-user PATH
  entry can shadow a tool at the same privilege; system installs are preferred,
  and the privileged helper no longer executes tools.
- `cargo-mutants` cannot build the Tauri crate in its scratch directory; the
  mutation gate is a recorded tooling blocker, not a pass.

## Reproduce

```sh
scripts/bench.sh
scripts/test.sh
npx tauri build --debug --no-bundle
```

## Proof run: 2026-12-14, after M2A

These are measurements from the current tree, not the earlier M0 snapshot.

| Workload | Measured | 100x target |
|---|---:|---:|
| terminal open + close | 0.667 ms | 6.7 us |
| `list_jobs` (10k jobs, 50 rows) | 0.138 ms | 1.38 us |
| FTS search (10k docs) | 2.982 ms | 29.8 us |
| job log tail (8 MB, 100 lines) | 0.061 ms | 0.61 us |
| Doctor cold | 15.162 ms | 151 us |
| Doctor warm | 1.466 ms | 14.7 us |
| first window mapped | 155-192 ms | 1.55-1.92 ms |
| first painted frame | 618-682 ms | 6.2-6.8 ms |
| Nmap `-sn 127.0.0.1` | 5 ms (5 runs) | 0.05 ms |
| full Rust+frontend gate | 3.6 s | 36 ms |

### Why 100x is impossible across the app

Amdahl's law: if a fraction `1-p` is fixed, `S_max = 1/(1-p)`, regardless of
how fast the `p` part becomes. The startup target is 6.2-6.8 ms total; mapping
the window alone takes 155-192 ms, before any Crucible code runs. Even an
infinitely fast app leaves that floor. An Nmap scan takes 5 ms outside the app;
the target is 0.05 ms, less than a terminal fork/exec (0.667 ms). The DB and
FTS targets are at or below SQLite call overhead. The gate target is 36 ms;
compilation and linting alone exceed it by two orders of magnitude.

The only path that exceeds 100x is the log tail on logs larger than 8 MB, where
the full read grows and the 64 KiB-window read does not. That is a property of
one I/O path, not of the app. Claiming "the app is 100x faster" would require
excluding the webview, process spawn, SQLite, the external tools, and the
compiler from the measurement — which is not the app.

### Why "100x safer" is not a statement

Security is a partial order over threats and properties, not a scalar. There is
no canonical ratio-scale metric: a change that removes one class of root code
execution can be worth everything in one threat model and nothing in another,
and a metric that counts findings can be gamed by renaming them. The trusted
computing base includes Linux, WebKitGTK, GTK, SQLite, Rust std and the external
tools; none is verified by this repository. A 100x risk reduction would require
a verified TCB and a complete threat model, and it would still fail against an
adversary who chooses a new strategy. The app also intentionally executes
network tools; removing that capability would make it safer and useless.

What can be proven is categorical: no generic root runner, no shell, strict CSP,
argv-only execution, private settings, bounded logs/output, URL userinfo
rejection, process-tree termination, and a single Safety Mode boundary. Those
are properties, not a multiplier.

### Why zero bugs cannot be proven

Rice's theorem: every non-trivial semantic property of partial computable
functions is undecidable. "This program is correct for all inputs" is
non-trivial, so no algorithm can decide it. Program equivalence is undecidable
too. A finite test suite samples inputs; it cannot prove absence, and the
specification and the compiler/OS/hardware TCB are additional assumptions.

This is not abstract here. The M2A audit found a High defect after the full
gate and CI were green: Nuclei findings were read from the event log instead of
raw stdout, so every scan reported zero findings. The gate did not catch it; the
audit did. That is direct evidence that "0 bugs" is not what 139 Rust tests and
106 frontend tests establish. They establish zero known failing checks at a
commit, which is the only honest claim.

### What can be guaranteed

- Budgets: Doctor cold <= 50 ms and warm <= 5 ms; first content <= 700 ms;
  terminal open <= 2 ms; DB list <= 5 ms; FTS <= 50 ms on the reference host.
- Security invariants: no shell, no generic root helper, strict CSP, argv-only
  external tools, private 0600/0700 storage, bounded logs and findings, Nmap and
  Nuclei backend policy checks.
- Quality: 139 Rust + 106 frontend tests, Lean model, real screenshots, CI gate.
- Residual risk: Linux/WebKit/SQLite/external tools, full-output retention,
  terminal output flooding, job concurrency beyond the runner semaphore, and
  future content-driven argv.

100x and zero bugs are not engineering targets; they are claims that would
require changing the measurement or the definition. The achievable target is
the measured floor above, with every known failure turned into a test.

## Reproduce the current measurements

```sh
scripts/bench-sprint2.sh
scripts/bench.sh
nmap -sn 127.0.0.1
scripts/test.sh
npm run build
```

Startup was measured on the Hyprland reference host with `grim` and a window
poll; the 155-192 ms window and 618-682 ms paint ranges are three runs. All other
numbers are warm runs on the same host.
