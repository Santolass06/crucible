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

## Proof run: product, Doctor and tests, after M2B

Date: 2026-12-14. Code at `4ea481c`, docs at `6bd3ae0`, CI green. This run
answers the same question for three layers: the product (window, terminal,
SQLite/FTS, log tail), the Doctor (cold and warm, tool probes, adapter reads) and
the test gate (guards, lint, build, Rust tests). It supersedes the M2A counts and
numbers above. It is not a claim about a microbenchmark isolated from the
product.

Environment: Arch/Omarchy reference host. Startup is the release binary in a
headless Sway output at 1920x1080 with software rendering; the window is polled
with `swaymsg`, the first painted frame with `grim` and `identify`. The other
numbers are warm release-mode benchmark tests. Ranges are three runs unless
stated.

### Product

| Workload | Measured | 100x target | Fixed floor |
|---|---:|---:|---|
| first window mapped | 133-283 ms | 1.33-2.83 ms | WebKit/GTK window creation |
| first painted frame | 1155-1356 ms | 11.6-13.6 ms | WebKit layout, paint and compositing |
| terminal open + close | 0.746 ms | 7.46 us | fork/exec + PTY allocation |
| `list_jobs` (10k jobs, 50 rows) | 0.141 ms | 1.41 us | one SQLite query + mutex |
| FTS search (10k documents) | 2.979 ms | 29.8 us | FTS tokenizer + query |
| job log tail (8 MB, 100 lines) | 0.060 ms | 0.60 us | 64 KiB window read |
| same 8 MB, full read | 4.859 ms | 48.6 us | linear read (81x slower) |

The startup target is 1.33-2.83 ms; mapping the window alone takes 133-283 ms,
before any Crucible code runs. Paint alone takes 1155-1356 ms against an
11.6-13.6 ms target. Even with infinitely fast Crucible code those floors remain.
Terminal, DB and FTS targets are at or below the cost of one system call,
process spawn or SQLite call. The only path
that crosses 100x is the large-log tail: the full read grows with the file while
the fixed window does not. At 8 MB it is 81x; at 16 MB it is about 162x. That is
one I/O path, not the product.

### Doctor

| Workload | Measured | 100x target | Fixed floor |
|---|---:|---:|---|
| `doctor.build_report` cold | 9.820 ms | 98.2 us | 14 external `--version` probes |
| `doctor.build_report` warm | 1.432 ms | 14.3 us | adapter/sysfs collection + cache |
| `tools.detect_all` cold | 9.492 ms | 94.9 us | process spawn per tool |
| `tools.detect_all` warm | 0.067 ms | 0.67 us | in-memory cache lookup |
| `adapters.collect` | 1.287 ms | 12.9 us | directory + sysfs reads |
| one `/usr/bin/true` spawn | 1 ms | 10 us | kernel fork/exec |
| one `nmap --version` | 3-14 ms | 0.03-0.14 ms | external binary |
| one sysfs open/read/close | 1.9-2.8 us | 0.019-0.028 us | kernel + filesystem |

Cold Doctor cannot reach 98.2 us because it deliberately spawns 14 external
binaries and even `/usr/bin/true` costs 1 ms. Warm Doctor cannot reach 14.3 us
because adapter collection alone is 1.287 ms and a single sysfs read is
1.9-2.8 us; the target is about six sysfs reads, while the collector walks
several interfaces and attributes. A 100x Doctor would require removing the
tool and adapter evidence that makes the Doctor useful.

### Tests

| Workload | Measured | 100x target | Fixed floor |
|---|---:|---:|---|
| full `scripts/test.sh` gate | 4144-4837 ms | 41.4-48.4 ms | guard + lint + build + compile |
| `guards.py` alone | 356-372 ms | 3.56-3.72 ms | Python startup 16-20 ms |
| `npm run lint` | 825-855 ms | 8.25-8.55 ms | Node startup 28-41 ms |
| `npm run build` | 2010-2118 ms | 20.1-21.2 ms | Node startup 28-41 ms |
| Rust test run | 1510-1558 ms | 15.1-15.6 ms | cargo + compile + 168 tests |
| `cargo fmt --check` | 113-123 ms | 1.13-1.23 ms | rustfmt process |
| 297 tests at the gate target | 41.4-48.4 ms total | 139-163 us/test | compile + process |

Even if every test were free, the gate cannot reach 41-48 ms: `cargo fmt
--check` alone takes 113-123 ms, and the Python guard takes 356-372 ms while
Python startup alone is 16-20 ms. The lint and build targets are below Node
startup. The gate is already parallel; the floor is the sum of process starts,
compilation, lint and the guard, not the tests.

### Why 100x is impossible, formally

Amdahl's law: if a fraction of a workload is fixed, `S_max = 1 / (1-p)` no
matter how fast the rest becomes. Equivalently, if `F` is the measured fixed
floor, the optimized time cannot be below `F`; a 100x result requires
`F <= T/100`. In these tables the fixed floor on every row except the large-log
tail is already above `T/100`. The product floor is WebKit window creation and
paint, process spawn, SQLite and the external tools. The Doctor floor is external
`--version` processes and sysfs. The test floor is rustfmt, Python, Node,
compilation and lint. Only a path whose fixed floor is negligible, such as the
large-log tail, can exceed 100x, and that path is not the product.

### Why "100x safer" is not a statement

Security is a partial order over threats and properties, not a ratio scale. The
trusted computing base here includes Linux, 250 normal Rust packages, 144
dynamic system libraries (WebKitGTK, JavaScriptCoreGTK, GTK, GLib, libsoup, libc,
Wayland/X11), SQLite, Rust std and external tools. None is verified by this
repository. The app's own code is about 9k Rust lines and 9.4k frontend lines
inside that base.

A 100x risk reduction would need a complete threat model and a verified TCB, and
it would still fail against a new strategy. The app intentionally executes
network tools; removing that capability would be safer and useless. What is
provable is categorical: no shell, no generic root helper, strict CSP, argv-only
external tools, private 0600/0700 settings and logs, bounded output, no
redirects in CVE checks, a single Safety Mode boundary and a zero-connection gate
test. Those are invariants, not a multiplier.

### Why zero bugs cannot be proven

Rice's theorem: every non-trivial semantic property of partial computable
functions is undecidable. "Correct for all inputs" is non-trivial; program
equivalence is undecidable. A finite suite samples inputs. The compiler, kernel,
WebKit and hardware are additional assumptions.

This is empirical, not only theoretical. The M2A audit found a High defect after
the full gate and CI were green: Nuclei findings were read from the event log
instead of raw stdout, so every scan reported zero findings. The M2B independent
audit then found ten more issues after the gate was green: one medium (a
truncated body could produce `safe/confirmed`) and nine low (percent-encoded
endpoint bypass, validator drift, a malformed-source crash, a mode race, stale
refresh, evidence labelling, timeout accounting, a demo validation gap and a
shape-only runtime digest). Nine were fixed; the digest remains an explicit
build-trust residual because the embedded pack is compiled into the binary.

The 168 Rust and 129 frontend tests establish zero known failing checks at this
commit, not zero bugs for all inputs. A green gate is evidence, not a proof.

### What can be guaranteed

- Budgets: Doctor cold <= 50 ms and warm <= 5 ms; first content <= 700 ms on the
  reference Hyprland host; terminal open <= 2 ms; DB list <= 5 ms; FTS <= 50 ms.
- Categorical security invariants listed above, with zero-connection tests for
  the CVE Safety Mode gate and the no-shell/argv guards.
- Quality evidence: 168 Rust + 129 frontend tests, Lean Safety mode model, five
  CVE entries x three fixtures, real screenshot, CI green.
- Residual risk: Linux/WebKit/SQLite/external tools, build-trusted embedded pack,
  future downloaded-pack signature/update path, output retention and concurrency
  beyond the runner/CVE gate.

### Reproduce

```sh
scripts/bench.sh
scripts/bench-sprint2.sh
scripts/test.sh
npm run lint
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
python3 scripts/guards.py
```

Startup was measured with `/tmp/proof-startup-m2b.sh` on a headless Sway output;
the script is intentionally outside the repo because it depends on the host
compositor. The release binary was built with `npx tauri build --no-bundle`.

## Proof run: product, Doctor and tests, after M2.5

Date: 2026-12-14. Code at `a9ce011`, docs at `253fbb8`, CI green
(`49343671569` on the code commit, `49344429644` on the docs commit). This run
repeats the three-layer proof after the Home Network Audit thin slice. It is a
measurement of the current product, not a microbenchmark removed from it.

Environment: Arch/Omarchy reference host. Startup is the release binary in a
headless Sway output at 1920x1080 with software rendering; the window is polled
with `swaymsg`, the first painted frame with `grim` and `identify`. The other
numbers are warm release-mode benchmark tests. Ranges are three runs unless
stated; the bench test was run three times and the first run in this session is
included in the ranges.

### Product

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| first window mapped | 132-218 ms | 1.32-2.18 ms | WebKit/GTK window creation |
| first painted frame | 1137-1226 ms | 11.37-12.26 ms | WebKit layout, paint and compositing |
| terminal open + close | 0.666-0.845 ms | 6.66-8.45 us | fork/exec + PTY allocation |
| `list_jobs` (10k jobs, 50 rows) | 0.134-0.152 ms | 1.34-1.52 us | one indexed SQLite query + mutex |
| FTS search (10k documents) | 2.981-3.150 ms | 29.8-31.5 us | FTS tokenizer + query + mutex |
| job log tail (8 MB, 100 lines) | 0.051-0.077 ms | 0.51-0.77 us | 64 KiB window open/seek/read/close |
| same 8 MB, full read | 3.614-5.228 ms | 36.1-52.3 us | linear read of the whole file |
| Home Audit `/24` scan (recorded) | 5.378 s | 53.8 ms | 1.5 s SSDP listen window + Nmap/HTTP timeouts |

The window target is below the cost of creating and painting a WebKit window
before any Crucible code runs. The paint target is smaller than the measured
paint alone. The terminal target is below one `/usr/bin/true` spawn (1 ms); the
DB list target is below one sysfs open/read/close (1.6-2.7 us); the FTS target
is 4-5x below a simple indexed SQLite list query (134-152 us). The log-tail
target is below one `read(2)`-sized operation once the file is opened. The full
read is useful as the scaling comparison: the fixed-window tail is 47-102x
faster than reading 8 MB, and the gap grows with file size, but the current
tail itself cannot be 100x faster because its target is below one syscall.

The Home Audit scan is a recorded synthetic `/24` run: audit events show
`scan_started` at 1797267681473 and `scan_completed` at 1797267686851 (5.378 s
between them; discovery plus the manual review step took another 6.761 s). The
scan alone has a fixed 1500 ms SSDP listen window
(`UPnP_PATIENCE`), larger than the 100x target of 53.8 ms, plus Nmap process
time and bounded HTTP/RTSP/TCP timeouts. Reducing the SSDP window to under 54 ms
would change discovery semantics, not merely make it faster.

### Doctor

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| `doctor.build_report` cold | 10.649-13.325 ms | 106.5-133.3 us | 14 external `--version` probes |
| `doctor.build_report` warm | 1.339-1.434 ms | 13.4-14.3 us | adapter/sysfs collection + cache |
| `tools.detect_all` cold | 12.861-16.130 ms | 128.6-161.3 us | process spawn per tool |
| `tools.detect_all` warm | 0.067-0.107 ms | 0.67-1.07 us | in-memory cache lookup |
| `adapters.collect` | 1.222-1.354 ms | 12.2-13.5 us | directory + sysfs reads |
| `settings.get` median | 0.0001 ms | 0.001 us (1 ns) | function call + mutex |
| one `/usr/bin/true` spawn | 1 ms | 10 us | kernel fork/exec |
| one `nmap --version` | 4-5 ms | 40-50 us | external binary startup |
| one sysfs open/read/close | 1.592-2.712 us | 0.016-0.027 us | kernel + filesystem |
| one `ip -4` address/route query | 2 ms | 20 us | external binary startup |

Cold Doctor cannot reach 106-133 us because it spawns 14 external binaries and
even `/usr/bin/true` costs 1 ms, ten times the target. Cold tool detection
cannot either: the same spawn floor applies to 14 tools, with `nmap --version`
at 4-5 ms. Warm Doctor cannot reach 13-14 us because adapter collection alone
is 1.222-1.354 ms and a single sysfs read is 1.6-2.7 us; the collector walks
multiple interfaces and attributes. A warm tool-cache lookup is small, but it
does not remove the adapter floor from the warm Doctor total. `settings.get` is
already a lock and clone; making it 100x faster would require a 1 ns path,
below the cost of the mutex and function call. Audit scope also starts two `ip`
processes (about 4 ms), already above the audit scan's 53.8 ms target when
combined with the 1.5 s SSDP window.

Removing the tool and adapter evidence would make the Doctor faster and
useless. The fixed floor is the evidence itself.

### Tests

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| full `scripts/test.sh` gate | 4905-5273 ms | 49.05-52.73 ms | guards + lint + build + compile |
| `guards.py` alone | 374-380 ms | 3.74-3.80 ms | Python startup 15-21 ms |
| `npm run lint` | 877-909 ms | 8.77-9.09 ms | Node startup 27-40 ms |
| `npm run build` | 2237-2254 ms | 22.37-22.54 ms | Node startup + Vite/TypeScript |
| Rust test run | 1603-1621 ms | 16.03-16.21 ms | cargo + compile + 196 tests |
| `cargo fmt --check` | 148-152 ms | 1.48-1.52 ms | rustfmt process |
| `cargo clippy -D warnings` | 138-170 ms | 1.38-1.70 ms | cargo + rustc |
| one `python3 -c pass` | 15-21 ms | 0.15-0.21 ms | Python startup |
| one `node -e 0` | 27-40 ms | 0.27-0.40 ms | Node startup |

The gate now runs **329 tests** (196 Rust + 133 frontend). At the 100x target of
49-53 ms, each test would have 149-160 us including guard, lint, build and
compile. `cargo fmt --check` alone takes 148-152 ms, three times the entire gate
target; `clippy` alone takes 138-170 ms; `guards.py` takes 374-380 ms and Python
startup alone is 15-21 ms. The lint target is below Node startup and the gate
target is below a single rustfmt invocation. Even making every test free would
leave the gate above its 100x target.

### Why 100x faster is impossible, formally

Amdahl's law: if a fraction of a workload has a fixed cost `F`, the optimized
time cannot be below `F`. Equivalently, if the current time is `T`, 100x faster
requires `T/100 >= F`, or `F <= T/100`. In the tables above, the fixed floor is
already above `T/100` on the dominant paths of all three layers:

- **Product:** WebKit window creation and paint, process spawn and PTY,
  SQLite/FTS prepare/step, the log-tail syscall, and the Home Audit SSDP listen
  window. Removing all Crucible code does not remove these floors.
- **Doctor:** external `--version` processes (14 of them), adapter sysfs reads,
  and the mutex/function-call floor of settings.
- **Tests:** rustfmt, clippy, Python startup, Node startup, cargo and the
  compiler. These run once per gate regardless of how fast the 329 tests are.

Only a path whose fixed floor is negligible can beat 100x. In this product the
only such observed path is the fixed-window log tail relative to a full-file
read (47-102x at 8 MB, growing with file size), and that is an alternative
implementation comparison, not 100x faster than the tail itself. A specific
micro-operation could be rewritten in theory, but the product, Doctor and gate
are dominated by floors outside the rewritten code.

### Why "100x safer" is not a statement

Security is a partial order over threats and properties, not a ratio scale. The
trusted computing base here includes Linux, 250 normal Rust packages, 144
dynamic system libraries (WebKitGTK, JavaScriptCoreGTK, GTK, GLib, libsoup,
libc, Wayland/X11), SQLite, Rust std, and external tools such as Nmap, `ip` and
the local fixture servers. None is verified by this repository. The app's own
code is now about 14.1k Rust lines and 11.1k frontend lines inside that base.
The Home Audit also adds an intentional network attack surface: Nmap discovery,
`ip` parsing, SSDP multicast, UPnP XML, HTTP/RTSP connections and report files.

A 100x risk reduction would require a complete threat model and a verified TCB,
and it would still fail against an adversary who chooses a new strategy. A
change that removes one class of root code execution can be worth everything in
one threat model and nothing in another; counting findings can be gamed by
renaming them. The app intentionally executes network tools and talks to LAN
devices; removing that capability would make it safer and useless.

What is provable is categorical: no generic root runner, no shell, strict CSP,
argv-only execution, no `unsafe`, private 0600/0700 settings and logs, bounded
output and timeouts, URL userinfo rejection, process-tree termination, a single
Safety Mode boundary, the audit level ceiling, one scope guard that rejects
public/CGNAT/link-local/VPN/loopback/wide targets, gateway containment,
one-attestation scope declaration, no redirects or body storage in CVE checks,
and in-scope-only UPnP descriptions. Those are invariants with tests, not a
multiplier. Adding features can also increase attack surface; safety is not a
monotone number.

### Why zero bugs, zero errors and zero warnings cannot be proven

Rice's theorem: every non-trivial semantic property of partial computable
functions is undecidable. "This program is correct for all inputs" is
non-trivial; program equivalence is undecidable. A finite suite samples inputs.
The compiler, kernel, WebKit, hardware and external tools are additional
assumptions. "Zero errors" for all runtime inputs and "zero warnings" for all
future compilers and linters cannot be proven either; even compiler diagnostics
are finite checks against one toolchain and one set of flags.

At this commit the gate has **zero known failing checks and zero known
compiler/lint warnings**: `scripts/test.sh` is green, release build has no
warnings, clippy runs with `-D warnings`, ESLint with `--max-warnings 0`, and
`cargo fmt --check` passes. That is a statement about the checks that ran, not a
universal zero.

This is empirical, not only theoretical:

- The M2A audit found a High defect after the full gate and CI were green:
  Nuclei findings were read from the event log instead of raw stdout, so every
  scan reported zero findings.
- The M2B independent audit found ten more issues after the gate was green: one
  medium (truncated body could produce `safe/confirmed`) and nine low
  (percent-encoded endpoint bypass, validator drift, a malformed-source crash, a
  mode race, stale refresh, evidence labelling, timeout accounting, a demo
  validation gap and a shape-only runtime digest). Nine were fixed; the digest
  remains an explicit build-trust residual because the embedded pack is compiled
  into the binary.
- The M2.5 real-app proof found a real bug after the gate and CI were green: a
  selected device was persisted with the stale `included` value because the
  check clones were taken before the selection update. It was fixed and locked
  by `selected_device_clones_are_marked_included`.

The 196 Rust and 133 frontend tests establish zero known failing checks at this
commit, not zero bugs for all inputs. A green gate is evidence, not a proof.

### What can be guaranteed

- Budgets: Doctor cold <= 50 ms (measured 10.6-13.3 ms) and warm <= 5 ms
  (1.34-1.43 ms); terminal open <= 2 ms (0.67-0.85 ms); DB list <= 5 ms
  (0.13-0.15 ms); FTS <= 50 ms (2.98-3.15 ms); log tail <= 1 ms (0.05-0.08 ms).
- Startup is bounded by WebKit/GTK: 132-218 ms window and 1137-1226 ms paint in
  headless Sway software rendering; the earlier Hyprland run measured 155-192 ms
  window and 618-682 ms paint. The first-content budget is a target for the
  reference Hyprland host, not headless software rendering.
- Categorical security invariants listed above, with zero-connection tests for
  the CVE Safety Mode gate, the no-shell/argv guards, scope rejection tests and
  report redaction tests.
- Quality evidence: 196 Rust + 133 frontend tests, Lean Safety mode model, eight
  CVE entries x three fixtures, real Home Audit /24 fixture run, screenshots
  `docs/screenshots/m2.5-audit.png` and `docs/screenshots/m2.5-audit-scope.png`,
  report `docs/proof/m2.5-audit-report.md`, CI green, zero known gate warnings.
- Residual risk: Linux/WebKit/SQLite/external tools, build-trusted embedded pack,
  future downloaded-pack signature/update path, mDNS/TLS/ONVIF/SMB and intrusive
  audit content not shipped, audit link-loss integration and Lean state model
  pending, output retention and concurrency beyond the runner/CVE/audit gates.

### Reproduce

```sh
scripts/bench.sh
scripts/bench-sprint2.sh
scripts/test.sh
npm run lint
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --all-features -- -D warnings
python3 scripts/guards.py
```

Startup was measured with `/tmp/proof-startup-m2b.sh` on a headless Sway output;
the script is intentionally outside the repo because it depends on the host
compositor. The release binary was built with `npx tauri build --no-bundle`. The
Home Audit synthetic run is described in `plan/sprint-05.md`; its fixture is
`scripts/audit_fixture.py`, run on a private `10.42.0.0/24` namespace.

## Proof run: product, Doctor and tests, after Sprint 06 (full M2.5)

Date: 2026-12-14 to 2026-12-15. Code at `7ce9482` (Sprint 06 feature code `be81500`, proof
fixes `679544f`, migration fix `7ce9482`), docs at `64b0aaf`; CI run
49424927661 is green in 3m10s on `64b0aaf`. This
run repeats the three-layer proof on the full M2.5 product and supersedes the
post-thin-slice numbers above. It also found a real upgrade bug, recorded under
"zero bugs" below.

Environment: the same Arch/Omarchy reference host. Startup is the release binary
(8.5 MiB, built with `npx tauri build --no-bundle`, no warnings) in a headless
Sway output at 1920x1080 with software rendering; window mapping is polled with
`swaymsg`, the first painted frame with `grim` and `identify`. Benchmarks are
warm release-mode tests. Ranges are three runs unless stated; microbenchmarks
and one gate run were taken while other test processes were active on the host,
which is noted where it matters.

### Product

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| first window mapped | 164-192 ms | 1.64-1.92 ms | WebKit/GTK window creation |
| first painted frame | 1327-1389 ms | 13.27-13.89 ms | WebKit layout, paint and compositing |
| terminal open + close | 0.928-1.041 ms | 9.28-10.41 us | fork/exec + PTY allocation |
| `list_jobs` (10k jobs, 50 rows) | 0.130-0.140 ms | 1.30-1.40 us | one indexed SQLite query + mutex |
| FTS search (10k documents) | 2.863-3.449 ms | 28.63-34.49 us | FTS tokenizer + query + mutex |
| job log tail (8 MB, 100 lines) | 0.058-0.106 ms | 0.58-1.06 us | 64 KiB window open/seek/read/close |
| same 8 MB, full read | 3.351-6.896 ms | 33.51-68.96 us | linear read of the whole file |
| Home Audit scan stage (synthetic /24) | 2.547 s | 25.47 ms | 1.5 s concurrent mDNS/SSDP/ONVIF discovery windows + Nmap/HTTP/TLS/RTSP timeouts |

The window target is below the cost of creating and painting a WebKit window
before any Crucible code runs. The paint target is roughly one hundredth of the
measured frame. The terminal target is 9-10 us, below one `/usr/bin/true` spawn
(1-3 ms); the DB list target (1.30-1.40 us) is below one sysfs open/read/close
(1.944-3.332 us); the FTS target (28.6-34.5 us) is below a simple indexed SQLite
list query (130-140 us). The log-tail target is below one open/seek/read/close
sequence. At 8 MB the fixed-window tail is 32-119x faster than reading the whole
file across runs, and the ratio grows with file size, but that is an
implementation comparison, not 100x faster than the current tail itself.

The Home Audit scan stage is measured from the persisted audit events of the
Sprint 06 synthetic `/24` run: audit `audit-1a275f9594a-0` has `scan_started`
1797275626912 and `scan_completed` 1797275629459 (2547 ms) for 3 selected
devices with Safe checks; the linked retest has `scan_started` 1797275919283 and
`scan_completed` 1797275921836 (2553 ms) with an Intrusive variant. A link-loss
scan has `scan_started` 1797276545504 and `link_lost` 1797276548258 (2754 ms,
aborted deliberately with a delayed fixture). The scan alone contains three
concurrent 1500 ms discovery windows (mDNS, SSDP and ONVIF), already 58 times
the 100x target of 25.47 ms before Nmap, HTTP, TLS, RTSP or ONVIF probes. Cutting
the discovery windows below 26 ms would change discovery semantics, not make the
same measurement faster.

### Doctor

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| `doctor.build_report` cold | 13.850-23.040 ms | 138.5-230.4 us | 14 external `--version` probes |
| `doctor.build_report` warm | 1.188-1.563 ms | 11.88-15.63 us | adapter/sysfs collection + cache |
| `tools.detect_all` cold | 13.088-16.943 ms | 130.9-169.4 us | process spawn per tool |
| `tools.detect_all` warm | 0.080-0.128 ms | 0.80-1.28 us | in-memory cache lookup |
| `adapters.collect` | 1.567-1.596 ms | 15.67-15.96 us | directory + sysfs reads |
| `settings.get` median | 0.0001 ms | 0.001 us (1 ns) | function call + mutex |
| one `/usr/bin/true` spawn | 1-3 ms | 10-30 us | kernel fork/exec |
| one `nmap --version` | 5-16 ms | 50-160 us | external binary startup |
| one sysfs open/read/close | 1.944-3.332 us | 0.019-0.033 us | kernel + filesystem |
| one `ip -4` query | 4-12 ms | 40-120 us | external binary startup |

Cold Doctor cannot reach 138-230 us because it spawns 14 external binaries and a
single `/usr/bin/true` costs 1-3 ms, five to twenty times the whole target. Cold
tool detection cannot either: the same spawn floor applies to 14 tools and
`nmap --version` alone is 5-16 ms. Warm Doctor cannot reach 12-16 us because
adapter collection alone is 1.57 ms and a single sysfs read is 1.9-3.3 us. The
warm tool-cache lookup is small, but it does not remove the adapter floor from
the warm Doctor total. `settings.get` is already a lock and clone; a 1 ns path
is below the cost of the mutex and function call. Audit scope also starts two
trusted `ip` processes per resolve; in this run one `ip -4` query was 4-12 ms,
already above the audit scan's 25.47 ms target before any network probe.

Removing the external probe or adapter evidence would make the Doctor faster and
useless. The fixed floor is the evidence itself.

### Tests

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| full `scripts/test.sh` gate (warm) | 5685-5950 ms | 56.85-59.50 ms | guards + lint + build + compile + Lean model |
| `scripts/test.sh` after a rebuild | 21099 ms | n/a | cargo rebuild of changed test targets |
| `guards.py` alone | 439-456 ms | 4.39-4.56 ms | Python startup + file scan + pack validation |
| `npm run lint` | 1070-1100 ms | 10.70-11.00 ms | Node startup + ESLint |
| `npm run build` | 2558-2678 ms | 25.58-26.78 ms | Node startup + Vite/TypeScript |
| Rust test run | 2731-3003 ms | 27.31-30.03 ms | cargo + compile + 241 tests + Lean differential |
| `scripts/models.sh` | 1188-1244 ms | 11.88-12.44 ms | Lean typecheck of both models |
| `cargo fmt --check` | 180-226 ms | 1.80-2.26 ms | rustfmt process |
| `cargo clippy -D warnings` | 149-292 ms | 1.49-2.92 ms | cargo + rustc |
| one `python3 -c pass` | 22-33 ms | 0.22-0.33 ms | Python startup |
| one `node -e 0` | 33-78 ms | 0.33-0.78 ms | Node startup |
| one `cargo --version` | 11-34 ms | 0.11-0.34 ms | cargo startup |

The gate now runs **377 tests** (241 Rust + 136 frontend; 5 Rust tests are
ignored manual benchmarks or root/environment-specific checks). At the 100x
target of 56.85-59.50 ms, each test would have 151-158 us including guard, lint,
build, compilation and the Lean model. `cargo fmt --check` alone takes 180-226
ms, three to four times the entire gate target; `clippy` alone takes 149-292 ms;
`guards.py` takes 439-456 ms; `scripts/models.sh` takes 1.2 s; `npm run lint`
takes 1.07 s. Even making every test free would leave the gate above its 100x
target. The gate is slightly slower than the
post-thin-slice run (4.91-5.27 s) because of the Lean model typecheck and 48
more tests, and still cannot approach 57-60 ms.

### Why 100x faster is impossible, formally

Amdahl's law: if a fraction of a workload has a fixed cost `F`, the optimized
time cannot be below `F`. If the current time is `T`, 100x faster requires
`T/100 >= F`, or `F <= T/100`. In the tables above the fixed floor is already
above `T/100` on the dominant paths of all three layers:

- **Product:** WebKit window creation and paint (13 ms target vs 1327-1389 ms
  actual), process spawn and PTY (9-10 us target vs 0.93-1.04 ms), SQLite/FTS
  prepare/step and mutexes (1.3-1.4 us and 28.6-34.5 us targets vs 0.13-0.14 ms
  and 2.86-3.45 ms), the log-tail syscall (0.58-1.06 us target), and the
  Home Audit's 1.5 s discovery windows (25.47 ms target).
- **Doctor:** 14 external `--version` processes, adapter sysfs reads, the
  mutex/function-call floor of settings, and trusted `ip` queries for audit
  scope.
- **Tests:** rustfmt, clippy, Python startup, Node startup, cargo, the compiler
  and the Lean model typecheck. These run once per gate regardless of test
  count.

Only paths whose fixed floor is negligible can beat 100x. The only such observed
comparison remains the fixed-window log tail relative to a full-file read
(32-119x at 8 MB, growing with file size), which is an alternative
implementation, not 100x faster than the current tail. A micro-operation could
be rewritten in theory, but the product, Doctor and gate are dominated by floors
outside the rewritten code.

### Why "100x safer" is not a statement

Security is a partial order over threats and properties, not a ratio scale. The
trusted computing base now includes Linux, 250 normal Rust packages (412 packages
in `Cargo.lock` including build and dev dependencies), 144 dynamic system
libraries (WebKitGTK, JavaScriptCoreGTK, GTK, GLib, libsoup, libc, Wayland/X11),
SQLite, Rust std, and external tools including Nmap, `ip`, `openssl` (used for
TLS certificate inspection) and the local fixture servers. None is verified by
this repository. The app's own code is now about 19.3k Rust lines and 11.5k
frontend lines inside that base. The full Home Audit adds intentional network
and parsing surface: mDNS multicast and compression-pointer parsing, SSDP/UPnP
XML, ONVIF WS-Discovery and SOAP `GetDeviceInformation` POST, TLS via
`openssl s_client`, RTSP, SMB2/SMB1 negotiation, optional Nmap
`smb-os-discovery`, `ip monitor link route`, retest reconciliation, audit search
indexing and schema migration of existing databases.

A 100x risk reduction would require a complete threat model and a verified TCB,
and it would still fail against an adversary who chooses a new strategy. A
change that removes one class of root code execution can be worth everything in
one threat model and nothing in another; counting findings can be gamed by
renaming them. The app intentionally executes network tools and talks to LAN
devices; removing that capability would make it safer and useless.

What is provable is categorical: no generic root runner, no shell, strict CSP,
argv-only execution, no `unsafe`, private 0600/0700 settings and logs, bounded
output/requests/timeouts, URL userinfo rejection, process-tree termination, one
Safety Mode boundary, audit level ceiling, destructive content refused,
per-device intrusive opt-in gated by policy in Rust and Lean, one scope guard
that rejects public/CGNAT/link-local/VPN/loopback/wide targets, gateway
containment, one-attestation scope declaration, off-link ONVIF/UPnP target
rejection, XML entity/XXE rejection, no redirects or body storage in CVE checks,
in-scope-only probes, link-loss cancellation with no auto-resume, search that
never indexes MAC/OUI/serial, share-report redaction at build time, and a
migration that preserves v3 rows. Those are invariants with tests, not a
multiplier. Adding features also increases attack surface; safety is not a
monotone number.

### Why zero bugs, zero errors and zero warnings cannot be proven

Rice's theorem: every non-trivial semantic property of partial computable
functions is undecidable. "This program is correct for all inputs" is
non-trivial; program equivalence is undecidable. A finite suite samples inputs.
The compiler, kernel, WebKit, hardware and external tools are additional
assumptions. "Zero errors" for all runtime inputs and "zero warnings" for all
future compilers and linters cannot be proven either; even compiler diagnostics
are finite checks against one toolchain and one set of flags.

At this commit the gate has **zero known failing checks and zero known
compiler/lint warnings**: `scripts/test.sh` is green, release build has no
warnings, clippy runs with `-D warnings`, ESLint with `--max-warnings 0`,
`cargo fmt --check` passes, and `scripts/models.sh` typechecks both Lean models.
That is a statement about the checks that ran, not a universal zero.

This is empirical, not only theoretical. Bugs escaped green gates four times:

- The M2A audit found a High defect after the full gate and CI were green:
  Nuclei findings were read from the event log instead of raw stdout, so every
  scan reported zero findings.
- The M2B independent audit found ten more issues after the gate was green: one
  medium (truncated body could produce `safe/confirmed`) and nine low
  (percent-encoded endpoint bypass, validator drift, a malformed-source crash, a
  mode race, stale refresh, evidence labelling, timeout accounting, a demo
  validation gap and a shape-only runtime digest). Nine were fixed; the digest
  remains an explicit build-trust residual because the embedded pack is compiled
  into the binary.
- The M2.5 real-app proof found a real bug after the gate and CI were green: a
  selected device was persisted with the stale `included` value; it was fixed
  and locked by `selected_device_clones_are_marked_included`.
- This proof found an upgrade crash after the Sprint 06 gate and CI were green:
  opening an existing schema-v3 database ran `CREATE INDEX jobs_audit_idx` on a
  `jobs` table that did not yet have `audit_id`, so the release app aborted at
  setup. It was fixed in `7ce9482`; `schema_v3_database_migrates_to_v4_without_losing_rows`
  seeds a v3 jobs/audits database, upgrades it, checks the rows and version, and
  the startup proof then passed on the same old database directory. A partial
  mutation run had also exposed two `LinkMonitor` mutants; both are now killed
  by `a_monitor_handles_a_missing_binary_without_panicking` and
  `dropping_the_monitor_kills_and_reaps_the_ip_process`.

The 241 Rust and 136 frontend tests establish zero known failing checks at this
commit, not zero bugs for all inputs. A green gate is evidence, not a proof.

### What can be guaranteed

- Budgets: Doctor cold <= 50 ms (measured 13.85-23.04 ms) and warm <= 5 ms
  (1.19-1.56 ms); terminal open <= 2 ms (0.93-1.04 ms); DB list <= 5 ms
  (0.13-0.14 ms); FTS <= 50 ms (2.86-3.45 ms); log tail <= 1 ms (0.06-0.11 ms).
- Startup in headless Sway software rendering: 164-192 ms window and
  1327-1389 ms paint. The earlier Hyprland run measured 155-192 ms window and
  618-682 ms paint; the first-content budget is a target for the reference
  Hyprland host, not headless software rendering.
- Home Audit synthetic `/24` scan stage: 2.547 s (Safe with 3 devices) and
  2.553 s (retest with an Intrusive variant), well under the 10-minute budget.
  The link-loss run aborted in 2.754 s with partial evidence kept.
- Categorical security invariants listed above, with zero-connection tests for
  the CVE Safety Mode gate and destructive refusal, no-shell/argv guards, scope
  rejection tests, ONVIF/UPnP off-link rejection, XXE rejection, report
  redaction tests, search redaction tests and share-export redaction tests.
- Quality evidence: 241 Rust + 136 frontend tests (377 total), Lean Safety mode
  and audit models, twelve CVE entries and thirteen variants x three fixtures,
  real Home Audit `/24` runs in `plan/sprint-05.md` and `plan/sprint-06.md`,
  screenshots `docs/screenshots/m2.5-audit.png`,
  `docs/screenshots/m2.5-audit-scope.png`,
  `docs/screenshots/m2.5-intrusive-review.png`,
  `docs/screenshots/m2.5-audit-findings.png`,
  `docs/screenshots/m2.5-retest-results.png`,
  `docs/screenshots/m2.5-retest-resolved.png` and
  `docs/screenshots/m2.5-link-loss.png`, reports
  `docs/proof/m2.5-audit-report.md`, `docs/proof/sprint-06-audit-report.md` and
  `docs/proof/sprint-06-retest-report.md`, CI green, zero known gate warnings.
- Residual risk: Linux/WebKit/SQLite/external tools and `openssl`/Nmap
  subprocesses, build-trusted embedded pack, future downloaded-pack
  signature/update path, destructive content and default-credential attempts not
  shipped, full mutation report not completed (Tauri rebuild cost; partial
  survivors killed), Lean not installed in CI (explicit skip there; local gate
  runs the model and differential), mDNS/SMB exercised by parser/negotiation
  tests and local listeners rather than the UI proof run, a full token-bucket
  timing test and full IEEE OUI database not shipped.

### Reproduce

```sh
scripts/bench.sh
scripts/bench-sprint2.sh
scripts/test.sh
npm run lint
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --all-features -- -D warnings
python3 scripts/guards.py
scripts/models.sh
npx tauri build --no-bundle
```

Startup was measured with `/tmp/proof-startup-m2b.sh` on a headless Sway output
using the existing `/tmp/crucible-ui` data directory, which was itself a
schema-v3 database: the first attempt crashed on the migration bug above, and
after the fix the three runs succeeded (164-192 ms window, 1327-1389 ms paint)
while migrating that old database. The Home Audit timing comes from the persisted
events of the synthetic `10.60.0.0/24` run described in `plan/sprint-06.md`; its
fixtures are in `scripts/audit_fixture.py`.


## Proof run: product, Doctor and tests, after Sprint 07 (M3 WiFi isolation)

Date: 2026-12-15. Code at `2a2005d` (Sprint 07 feature code `4dd540d`, CI record
`2a2005d`). CI run 49444144020 is green in 4m34s on `4dd540d`; final CI run
49444857692 is green in 3m57s on `2a2005d`. This run repeats the three-layer
proof on the M3 product and supersedes the post-Sprint-06 numbers above.

Environment: the same Arch/Omarchy reference host. Startup is the release binary
(8.8 MiB, built with `npx tauri build --no-bundle`, no warnings) in a headless
Sway output at 1920x1080 with software rendering; window mapping is polled with
`swaymsg`, the first painted frame with `grim` and `identify`. Benchmarks are
warm release-mode tests. Ranges are three runs unless stated; startup has two
three-run sets, and microbenchmarks/one gate run were taken while normal
desktop applications were active on the host. The startup data directory
`/tmp/crucible-ui` was a real schema-v4 database; the first run migrated it to
schema v5.

### Product

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| first window mapped | 131-245 ms | 1.31-2.45 ms | WebKit/GTK window creation; first run migrated v4 to v5 |
| first painted frame | 1168-1329 ms | 11.68-13.29 ms | WebKit layout, paint and compositing |
| terminal open + close | 0.615-0.723 ms | 6.15-7.23 us | fork/exec + PTY allocation |
| `list_jobs` (10k jobs, 50 rows) | 0.144-0.159 ms | 1.44-1.59 us | one indexed SQLite query + mutex |
| FTS search (10k documents) | 3.209-3.313 ms | 32.09-33.13 us | FTS tokenizer + query + mutex |
| job log tail (8 MB, 100 lines) | 0.049-0.058 ms | 0.49-0.58 us | 64 KiB window open/seek/read/close |
| same 8 MB, full read | 3.328-4.494 ms | 33.28-44.94 us | linear read of the whole file |
| Home Audit scan stage (synthetic /24) | 2.028-2.553 s | 20.28-25.53 ms | 1.5 s concurrent mDNS/SSDP/ONVIF discovery windows + Nmap/HTTP/TLS/RTSP timeouts |
| `crucible-helper self-check` via `sudo -n` | 12-16 ms | 0.12-0.16 ms | `sudo` + helper process spawn (one `/usr/bin/true` is 1-3 ms) |
| WiFi injection probe on MT7612U (`aireplay-ng --test`) | 9.055 s | 90.55 ms | bounded 30-try probe runtime and external tool startup |
| WiFi capture (real MT7612U) | 10 s requested | 100 ms | deliberate bounded observation window plus airodump-ng startup |

The window target is below the cost of creating and painting a WebKit window
before any Crucible code runs. The paint target is roughly one hundredth of the
measured frame. The terminal target is 6-7 us, below one `/usr/bin/true` spawn
(1-3 ms); the DB list target (1.44-1.59 us) is below one sysfs open/read/close
(1.711-2.227 us); the FTS target (32.1-33.1 us) is below a simple indexed
SQLite list query (144-159 us). The log-tail target is below one
open/seek/read/close sequence. At 8 MB the fixed-window tail is 67-77x faster
than reading the whole file across paired runs (57-92x using run extremes), and
the ratio grows with file size, but that is an implementation comparison, not
100x faster than the current tail itself.

The Home Audit scan stage is measured from persisted events in the Sprint 06
synthetic `10.60.0.0/24` run (`/tmp/s6-proof`): audit `audit-1a275f9594a-0` has
`scan_started` 1797275626912 and `scan_completed` 1797275629459 (2547 ms);
linked retest `audit-1a275fdc4ab-32` has 1797275919283 to 1797275921836
(2553 ms); safe audit `audit-1a276034ae2-65` has 1797276500600 to
1797276502628 (2028 ms); link-loss audit `audit-1a2760770ce-75` has
`scan_started` 1797276545504 and `link_lost` 1797276548258 (2754 ms, aborted
deliberately with a delayed fixture). Each scan contains three concurrent
1500 ms discovery windows (mDNS, SSDP and ONVIF), already 59-74 times the 100x
target of 20.28-25.53 ms before Nmap, HTTP, TLS, RTSP or ONVIF probes. Cutting
the discovery windows below 20-26 ms would change discovery semantics, not make
the same measurement faster.

The WiFi helper self-check target of 0.12-0.16 ms is below a single
`/usr/bin/true` spawn (1-3 ms) and far below a normal `sudo -n true` invocation
(13-14 ms; one cold 53 ms run). The real MT7612U injection probe took 9.055 s
for `aireplay-ng --test` to complete its bounded 30-try test; its 100x target of
90.55 ms is below the tool's own startup/runtime semantics. A requested 10 s
capture takes the observation window by definition; a 100 ms version would be a
different feature. These measurements come from
`docs/proof/sprint-07-wifi.md`.

### Doctor

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| `doctor.build_report` cold | 10.610-12.143 ms | 106.1-121.4 us | version probes for the 6 installed tools (14 registry entries) + adapter/sysfs collection |
| `doctor.build_report` warm | 1.174-1.581 ms | 11.74-15.81 us | adapter/sysfs collection + version cache |
| `tools.detect_all` cold | 10.846-12.485 ms | 108.5-124.9 us | process spawn per installed tool |
| `tools.detect_all` warm | 0.068-0.095 ms | 0.68-0.95 us | in-memory cache lookup |
| `adapters.collect` | 1.293-1.324 ms | 12.93-13.24 us | directory + sysfs reads |
| `settings.get` median | 0.0001 ms | 0.001 us (1 ns) | function call + mutex |
| one `/usr/bin/true` spawn | 1-3 ms | 10-30 us | kernel fork/exec |
| one `nmap --version` | 4-7 ms | 40-70 us | external binary startup |
| one sysfs open/read/close | 1.711-2.227 us | 0.017-0.022 us | kernel + filesystem |
| one `ip -4` query | 2-11 ms | 20-110 us | external binary startup |
| one `sudo -n true` | 13-14 ms (cold 53 ms) | 0.13-0.14 ms | sudo/polkit path + process spawn |
| `crucible-helper self-check` via `sudo -n` | 12-16 ms | 0.12-0.16 ms | sudo + helper process spawn |

Cold Doctor cannot reach 106-121 us because it spawns external binaries for
the installed tools and a single `/usr/bin/true` costs 1-3 ms, ten to thirty
times the whole target. Cold tool detection cannot either: the same spawn floor
applies per installed tool and `nmap --version` alone is 4-7 ms. Warm Doctor
cannot reach 11.7-15.8 us because adapter collection alone is 1.293-1.324 ms
and a single sysfs read is 1.7-2.2 us. The warm tool-cache lookup is small, but
it does not remove the adapter floor from the warm Doctor total.
`settings.get` is already a lock and clone; a 1 ns path is below the cost of the
mutex and function call. Audit scope also starts two trusted `ip` processes per
resolve; in this run one `ip -4` query was 2-11 ms, already above the Home Audit
scan's 20-26 ms target before any network probe. The new WiFi helper adds a
root-owned process boundary: even `self-check` costs 12-16 ms, two orders of
magnitude above its 0.12-0.16 ms 100x target.

Removing the external probe, adapter evidence or root helper boundary would
make the Doctor faster and useless. The fixed floor is the evidence itself.

### Tests

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| full `scripts/test.sh` gate (warm) | 6139-7295 ms | 61.39-72.95 ms | guards + lint + build + compile + Lean models |
| release build (`npx tauri build --no-bundle`) | 101319 ms | 1013 ms | rustc/link + WebKit release build |
| `guards.py` alone | 477-484 ms | 4.77-4.84 ms | Python startup + file scan + pack validation + WiFi guard |
| `npm run lint` | 1050-1092 ms | 10.50-10.92 ms | Node startup + ESLint |
| `npm run build` | 2793-2867 ms | 27.93-28.67 ms | Node startup + Vite/TypeScript |
| Rust test run | 3284-3361 ms | 32.84-33.61 ms | cargo + 279 Rust tests + Lean differentials |
| `scripts/models.sh` | 1638-1719 ms | 16.38-17.19 ms | Lean typecheck of both models |
| `cargo fmt --check` | 254-270 ms | 2.54-2.70 ms | rustfmt process |
| `cargo clippy -D warnings` | 151-173 ms | 1.51-1.73 ms | cargo + rustc |
| one `python3 -c pass` | 19-52 ms | 0.19-0.52 ms | Python startup (52 ms outlier) |
| one `node -e 0` | 27-39 ms | 0.27-0.39 ms | Node startup |
| one `cargo --version` | 7-10 ms | 0.07-0.10 ms | cargo startup |

The gate now runs **425 tests** (279 Rust + 146 frontend; 5 Rust tests are
ignored manual benchmarks or root/environment-specific checks). At the 100x
target of 61.39-72.95 ms, each test would have 144-172 us including guard, lint,
build, compilation and both Lean models. `cargo fmt --check` alone takes
254-270 ms, 3.5-4.4 times the entire gate target; `clippy` alone takes 151-173
ms; `guards.py` takes 477-484 ms; `scripts/models.sh` takes 1.64-1.72 s;
`npm run lint` takes 1.05-1.09 s; `npm run build` takes 2.79-2.87 s. Even
making every test free would leave the gate above its 100x target. The gate is
slower than the post-Sprint-06 run (5.69-5.95 s) because it now typechecks the
WiFi Lean model, runs 48 more tests and scans the new WiFi guards.

### Why 100x faster is impossible, formally

Amdahl's law: if a fraction of a workload has a fixed cost `F`, the optimized
time cannot be below `F`. If the current time is `T`, 100x faster requires
`T/100 >= F`, or `F <= T/100`. In the tables above the fixed floor is already
above `T/100` on the dominant paths of all three layers:

- **Product:** WebKit window creation and paint (11.7-13.3 ms target vs
  1168-1329 ms actual), process spawn and PTY (6-7 us target vs 0.62-0.72 ms),
  SQLite/FTS prepare/step and mutexes (1.4-1.6 us and 32-33 us targets vs
  0.14-0.16 ms and 3.21-3.31 ms), the log-tail syscall (0.49-0.58 us target),
  the Home Audit's 1.5 s discovery windows (20-26 ms target), the WiFi helper
  process boundary (0.12-0.16 ms target vs 12-16 ms), the real injection
  probe's 9.055 s vs 90.55 ms target and the 10 s capture window vs 100 ms
  target.
- **Doctor:** external `--version` processes for installed tools, adapter
  sysfs reads (1.293-1.324 ms), the mutex/function-call floor of settings,
  trusted `ip` queries for audit scope, and sudo + helper startup for WiFi.
- **Tests:** rustfmt, clippy, Python startup, Node startup, cargo, the compiler,
  release linking and two Lean model typechecks. These run once per gate
  regardless of test count.

Only paths whose fixed floor is negligible can beat 100x. The only such observed
comparison remains the fixed-window log tail relative to a full-file read
(67-77x across paired runs at 8 MB, growing with file size), which is an
alternative implementation, not 100x faster than the current tail. A micro
operation could be rewritten in theory, but the product, Doctor and gate are
dominated by floors outside the rewritten code.

### Why "100x safer" is not a statement

Security is a partial order over threats and properties, not a ratio scale. The
trusted computing base now includes Linux, 250 normal Rust packages (412 packages
in `Cargo.lock` including build and dev dependencies), 144 dynamic system
libraries for the app (5 for the helper) including WebKitGTK,
JavaScriptCoreGTK, GTK, GLib, libsoup, libc, Wayland/X11, SQLite, Rust std, the
root-owned `crucible-helper` binary, Linux network namespaces, cfg80211/mac80211
and the MT7612U driver/firmware, NetworkManager, sudo/pkexec, and external tools
including Nmap, `ip`, `iw`, `rfkill`, `nmcli`, `ethtool`, `openssl`,
`airodump-ng`, `aireplay-ng` and `aircrack-ng`. hostapd/reaver/WPS tools are
optional lab/runtime dependencies and are absent on the reference host. None is
verified by this repository. The app's own code is now about 27.9k Rust lines
and 14.7k frontend lines inside that base (the new `wifi` module alone is 7.5k
Rust lines; WiFi UI/tests 2.4k frontend lines).

M3 adds intentional privilege and network surface: a root-owned helper parsing
typed JSON, netns/wiphy moves, target-only rfkill, regulatory restore, dropping
to the invoking UID with `NET_RAW`/`NET_ADMIN`, raw monitor capture, packet/CSV
parsing, deauth frame injection, bounded WPS exchange, MAC changes, handshake
storage/verification and offline cracking. That increases capability and
attack surface; it is not a monotone safety improvement. A 100x risk reduction
would require a complete threat model and a verified TCB, and it would still
fail against an adversary who chooses a new strategy. A change that removes one
class of root-code or network-abuse risk can be worth everything in one threat
model and nothing in another; counting findings can be gamed by renaming them.
The app intentionally executes network tools, moves radios and talks to LAN
devices; removing that capability would make it safer and useless.

What is provable is categorical: no generic root runner, no shell, strict CSP,
argv-only execution, no `unsafe`, private 0600/0700 settings/logs/journal/
captures, bounded output/requests/timeouts/captures, helper UID drop and
capability bounding, wiphy-only namespace move (never netdev move), target-only
rfkill, regulatory watchdog/restore, no global `pkill`/`airmon-ng check kill`,
shared-adapter explicit opt-in and transient monitor cleanup, capability matrix
hiding unproven actions, Destructive gate for deauth/WPS, bounded targeted
deauth with broadcast off by default, WPS/PIN redaction, masked adapter MACs in
UI, URL userinfo rejection, process-tree termination, one Safety Mode boundary,
audit level ceiling, destructive home-audit content refused, per-device
intrusive opt-in gated in Rust and Lean, one scope guard that rejects
public/CGNAT/link-local/VPN/loopback/wide targets, gateway containment,
one-attestation scope declaration, off-link ONVIF/UPnP target rejection, XML
entity/XXE rejection, no redirects or body storage in CVE checks,
in-scope-only probes, link-loss cancellation with no auto-resume, search that
never indexes MAC/OUI/serial, share-report redaction at build time, and
migrations that preserve v3/v4 rows. Those are invariants with tests, not a
multiplier.

### Why zero bugs, zero errors and zero warnings cannot be proven

Rice's theorem: every non-trivial semantic property of partial computable
functions is undecidable. "This program is correct for all inputs" is
non-trivial; program equivalence is undecidable. A finite suite samples inputs.
The compiler, kernel, WebKit, hardware, firmware and external tools are
additional assumptions. "Zero errors" for all runtime inputs and "zero warnings"
for all future compilers and linters cannot be proven either; even compiler
diagnostics are finite checks against one toolchain and one set of flags.

At this commit the gate has **zero known failing checks and zero known
compiler/lint warnings**: `scripts/test.sh` is green, release build has no
warnings, clippy runs with `-D warnings`, ESLint with `--max-warnings 0`,
`cargo fmt --check` passes, and `scripts/models.sh` typechecks both Lean models.
That is a statement about the checks that ran, not a universal zero.

This is empirical, not only theoretical. Before Sprint 07, four bugs escaped
green gates: the M2A raw-stdout Nuclei bug, ten M2B audit findings (one medium
and nine low), the M2.5 stale `included` bug, and the Sprint 06 schema-v3
migration crash (`CREATE INDEX jobs_audit_idx` before `audit_id`). Sprint 07
added five defects that the unit suite alone did not catch until real hardware/
app/lab testing; all were fixed and locked with tests before the final green
gate and CI:
- the helper built `--ambient-caps +net_raw,net_admin` without a `+` before the
  second capability, so real `setpriv` rejected it (`helper_ops_reject...` now
  asserts the per-capability `+` format and the real helper proof passed);
- `aireplay-ng --test/--deauth` needed `NET_ADMIN` as well as `NET_RAW`; the
  real MT7612U probe failed until the capability was added (`monitor_capture...`
  asserts both caps);
- moving a monitor interface back while it was up left NetworkManager unaware
  of the returned adapter; stop now brings it down and sets managed inside the
  namespace before move-back and only unmanages adapters that were connected/
  connecting (`stop_kills_namespace...` and real NM/route proof);
- inventory marked the active session's namespace as stale because it only
  checked `/run/netns`; it now asks helper `netns.state`
  (`inventory_does_not_mark_an_active_session_namespace_as_stale`);
- aircrack-ng 1.7 does not print `N handshake` when invoked without a wordlist;
  verification now converts with `-j` and requires a written HCCAPX
  (`lab_capture_verifies_and_cracks_with_a_known_wordlist` and real hwsim
  capture import).
The earlier partial mutation run also exposed two `LinkMonitor` mutants, now
killed by `a_monitor_handles_a_missing_binary_without_panicking` and
`dropping_the_monitor_kills_and_reaps_the_ip_process`.

The 279 Rust and 146 frontend tests establish zero known failing checks at this
commit, not zero bugs for all inputs. A green gate is evidence, not a proof.

### What can be guaranteed

- Budgets: Doctor cold <= 50 ms (measured 10.61-12.14 ms) and warm <= 5 ms
  (1.17-1.58 ms); terminal open <= 2 ms (0.62-0.72 ms); DB list <= 5 ms
  (0.14-0.16 ms); FTS <= 50 ms (3.21-3.31 ms); log tail <= 1 ms
  (0.049-0.058 ms); WiFi helper self-check 12-16 ms is a privileged boundary,
  not a latency budget.
- Startup in headless Sway software rendering: 131-149 ms window and
  1168-1217 ms paint after the migration run; the run that migrated v4 to v5
  measured 245 ms window and 1329 ms paint (overall 131-245 ms window,
  1168-1329 ms paint). The earlier Hyprland run measured 155-192 ms window and
  618-682 ms paint; the first-content budget is a target for the reference
  Hyprland host, not headless software rendering.
- Home Audit synthetic `/24` scan stage: 2.028-2.553 s across persisted Safe/
  Intrusive/retest runs, well under the 10-minute budget; link-loss abort in
  2.754 s with partial evidence kept.
- WiFi real proof: isolated MT7612U session with `wlo1` route/gateway intact;
  monitor channel 6; injection probe passed in 9.055 s; 10 s capture stored
  private 0600 PCAP/CSV; MAC change/restore; clean stop restored NetworkManager,
  managed type and `wlo1`; kill -9 + relaunch recovered namespace/journal
  automatically; hwsim lab handshake verified and cracked to
  `cruciblelabpass` (`docs/proof/sprint-07-wifi.md`).
- Categorical security invariants listed above, with zero-connection tests for
  the CVE Safety Mode gate and destructive refusal, no-shell/argv guards,
  helper UID/capability checks, scope rejection tests, ONVIF/UPnP off-link
  rejection, XXE rejection, report redaction tests, search redaction tests,
  share-export redaction tests and WiFi guard self-test.
- Quality evidence: 279 Rust + 146 frontend tests (425 total), Lean Safety
  mode, audit model (780-line differential) and WiFi model (336-line
  differential), twelve CVE entries and thirteen variants x three fixtures,
  real Home Audit `/24` runs in `plan/sprint-05.md` and `plan/sprint-06.md`,
  real WiFi proof in `docs/proof/sprint-07-wifi.md`, screenshots
  `docs/screenshots/m2.5-audit.png`, `docs/screenshots/m2.5-audit-scope.png`,
  `docs/screenshots/m2.5-intrusive-review.png`,
  `docs/screenshots/m2.5-audit-findings.png`,
  `docs/screenshots/m2.5-retest-results.png`,
  `docs/screenshots/m2.5-retest-resolved.png`,
  `docs/screenshots/m2.5-link-loss.png`,
  `docs/screenshots/m3-wifi-session.png` and
  `docs/screenshots/m3-wifi-handshake-cracked.png`, reports
  `docs/proof/m2.5-audit-report.md`, `docs/proof/sprint-06-audit-report.md`,
  `docs/proof/sprint-06-retest-report.md` and
  `docs/proof/sprint-07-wifi.md`, CI green, zero known gate warnings.
- Residual risk: Linux/WebKit/SQLite/NetworkManager/cfg80211/USB WiFi firmware/
  external tools and `openssl`/Nmap/`iw`/`airodump-ng`/`aireplay-ng`/
  `aircrack-ng` subprocesses, root helper surface, build-trusted embedded pack,
  future downloaded-pack signature/update path, destructive home-audit content
  and default-credential attempts not shipped, full mutation report not
  completed (Tauri rebuild cost; partial survivors killed), Lean not installed
  in CI (explicit skip there; local gate runs both models and differentials),
  mDNS/SMB exercised by parser/negotiation tests and local listeners rather
  than the UI proof run, real RF deauth/WPS against a physical lab AP and
  physical shared-adapter mode not exercised, hashcat/reaver/WPS tools absent
  on the reference host (fixture/fake-radio proof only), a full token-bucket
  timing test and full IEEE OUI database not shipped.

### Reproduce

```sh
scripts/bench.sh
scripts/bench-sprint2.sh
scripts/test.sh
npm run lint
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --all-features -- -D warnings
python3 scripts/guards.py
scripts/models.sh
npx tauri build --no-bundle
```

Startup was measured with `/tmp/proof-startup-m2b.sh` on a headless Sway output
using the existing `/tmp/crucible-ui` data directory, which was a schema-v4
database. The first run migrated it to v5 (245 ms window, 1329 ms paint) and the
next two runs of that set measured 131 ms/1216 ms and 145 ms/1217 ms; a second
set of three runs on the migrated v5 database measured 149 ms/1207 ms,
133 ms/1182 ms and 138 ms/1168 ms. Overall six runs: 131-245 ms window,
1168-1329 ms paint; warm after migration: 131-149 ms window, 1168-1217 ms paint.
The Home Audit timing comes from the persisted events of the synthetic
`10.60.0.0/24` runs in `/tmp/s6-proof` described in `plan/sprint-06.md`; its
fixtures are in `scripts/audit_fixture.py`. WiFi timings and behavior come from
`docs/proof/sprint-07-wifi.md`.

## Proof run: product, Doctor and tests, after Sprint 08 (M4A Arsenal, Hydra, Cameradar, reports)

Date: 2026-12-15. Code at `46b18df` (Sprint 08 feature code `d532793`,
CI record `46b18df`); this proof document follows that code. The measurements
were taken on the working tree with the same source, after the Sprint 08 gate
and CI were green. CI run 49506926268 is green in 3m18s on proof commit
`90ef8b6`. This section supersedes the post-Sprint-07 numbers above.

Environment: the same Arch/Omarchy reference host. Startup is the release
binary (9,741,160 bytes, `npx tauri build --no-bundle`, no warnings, 95,412 ms)
in a headless Sway output at 1920x1080 with software rendering. Window mapping
is polled with `swaymsg`, the first painted frame with `grim` and `identify`.
Benchmarks are warm release-mode tests; ranges are three runs unless stated.

Startup used two data sets. The migration set copied the Sprint 06 schema-v4
`/tmp/s6-proof` database into `/tmp/crucible-ui-v4`; its first run migrated it
to schema v6 and the next two runs were warm. The second set used the existing
`/tmp/crucible-ui` schema-v5 database, whose first run had already migrated to
v6; all three runs were warm. The Home Audit scan timing is unchanged from
Sprint 06 and comes from the persisted events of the synthetic
`10.60.0.0/24` runs in `/tmp/s6-proof`; the audit code did not change in
Sprint 08. WiFi injection and capture values are unchanged from the Sprint 07
real MT7612U proof in `docs/proof/sprint-07-wifi.md`.

### Product

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| first window mapped | 128-231 ms | 1.28-2.31 ms | WebKit/GTK window creation; migration set includes v4 to v6 |
| first painted frame | 1141-1291 ms | 11.41-12.91 ms | WebKit layout, paint and compositing |
| terminal open + close | 0.867-1.026 ms | 8.67-10.26 us | fork/exec + PTY allocation |
| `list_jobs` (10k jobs, 50 rows) | 0.137-0.156 ms | 1.37-1.56 us | one indexed SQLite query + mutex |
| FTS search (10k documents) | 2.858-3.171 ms | 28.58-31.71 us | FTS tokenizer + query + mutex |
| job log tail (8 MB, 100 lines) | 0.069-0.097 ms | 0.69-0.97 us | 64 KiB window open/seek/read/close |
| same 8 MB, full read | 3.357-4.924 ms | 33.57-49.24 us | linear read of the whole file |
| Home Audit scan stage (synthetic /24) | 2.028-2.553 s | 20.28-25.53 ms | three concurrent 1.5 s discovery windows + probes |
| `crucible-helper self-check` via `sudo -n` | 13-19 ms | 0.13-0.19 ms | `sudo` + helper process spawn |
| WiFi injection probe on MT7612U (unchanged) | 9.055 s | 90.55 ms | bounded 30-try probe runtime |
| WiFi capture (unchanged) | 10 s requested | 100 ms | deliberate bounded observation window |

The window target is below the cost of creating and painting a WebKit window
before the first Crucible frame. The paint target is roughly one hundredth of
the measured frame. The terminal target is 9-10 us, below one `/usr/bin/true`
spawn (1 ms); the DB list target (1.37-1.56 us) is below one sysfs
open/read/close (1.606-2.317 us); the FTS target (28.6-31.7 us) is below a
simple indexed SQLite list query (137-156 us); the log-tail target is below one
open/seek/read/close sequence.

At 8 MB the fixed-window tail is 49-57x faster than reading the whole file
across paired runs (35-71x using run extremes), and the ratio grows with file
size, but that is an implementation comparison, not 100x faster than the
current tail itself. It no longer reaches 100x at this size in this run.

The Home Audit scan contains three concurrent 1500 ms discovery windows
(mDNS, SSDP and ONVIF), already 59-74 times the 100x target before Nmap, HTTP,
TLS, RTSP or ONVIF probes. The helper self-check target of 0.13-0.19 ms is
below a single `/usr/bin/true` spawn and far below `sudo -n true` (11-16 ms) and
the helper self-check itself (13-19 ms). The real injection probe and a
requested 10 s capture have their own deliberate runtime; their 100x targets
are below tool startup and the observation window semantics.

### Doctor

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| `doctor.build_report` cold | 23.422-26.444 ms | 234-264 us | version probes for 6 installed tools (14 registry entries) + adapter/sysfs collection |
| `doctor.build_report` warm | 1.917-2.376 ms | 19.2-23.8 us | adapter/sysfs collection + version cache |
| `tools.detect_all` cold | 11.665-19.216 ms | 117-192 us | process spawn per installed tool |
| `tools.detect_all` warm | 0.082-0.126 ms | 0.82-1.26 us | in-memory cache lookup |
| `adapters.collect` | 1.382-2.186 ms | 13.8-21.9 us | directory + sysfs reads |
| `settings.get` median | 0.0001 ms | 1 ns | function call + mutex |
| one `/usr/bin/true` spawn | 1 ms | 10 us | kernel fork/exec |
| one `nmap --version` | 3-4 ms | 30-40 us | external binary startup |
| one sysfs open/read/close | 1.606-2.317 us | 0.016-0.023 us | kernel + filesystem |
| one `ip -4` query | 2 ms | 20 us | external binary startup |
| one `sudo -n true` | 11-16 ms | 0.11-0.16 ms | sudo/polkit path + process spawn |
| `crucible-helper self-check` via `sudo -n` | 13-19 ms | 0.13-0.19 ms | sudo + helper process spawn |

Cold Doctor cannot reach 234-264 us because one `/usr/bin/true` costs 1 ms
(3.8-4.3 times the whole target), one `nmap --version` costs 3-4 ms and the
installed-tool probes themselves run in that cold path. Cold tool detection
cannot either, for the same spawn floor. Warm Doctor cannot reach 19-24 us
because `adapters.collect` alone costs 1.382-2.186 ms and the warm cache only
removes the version probes, not adapter/sysfs collection. `settings.get` is
already a lock and clone; a 1 ns path is below the cost of the mutex and
function call. Audit scope also starts trusted `ip` processes; one query is
2 ms, already above the Home Audit scan target before any network probe.

Removing the external probes, adapter evidence or root helper boundary would
make the Doctor faster and useless. The fixed floor is the evidence itself.

### Tests

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| full `scripts/test.sh` gate (warm) | 6783-7190 ms | 67.83-71.90 ms | guards + lint + build + compile + Lean models |
| release build (`npx tauri build --no-bundle`) | 95412 ms | 954 ms | rustc/link + WebKit release build |
| `guards.py` alone | 463-474 ms | 4.63-4.74 ms | Python startup + file scan + pack validation + Arsenal guard |
| `npm run lint` | 1103-1107 ms | 11.03-11.07 ms | Node startup + ESLint |
| `npm run build` | 2858-2880 ms | 28.58-28.80 ms | Node startup + Vite/TypeScript |
| Rust test run | 3137-3184 ms | 31.37-31.84 ms | cargo + 302 Rust tests + Lean differentials |
| `scripts/models.sh` | 1399-1465 ms | 13.99-14.65 ms | Lean typecheck of both models |
| `cargo fmt --check` | 262-267 ms | 2.62-2.67 ms | rustfmt process |
| `cargo clippy -D warnings` | 135-157 ms | 1.35-1.57 ms | cargo + rustc |
| one `python3 -c pass` | 16-26 ms | 0.16-0.26 ms | Python startup |
| one `node -e 0` | 29-37 ms | 0.29-0.37 ms | Node startup |
| one `cargo --version` | 7-8 ms | 0.07-0.08 ms | cargo startup |

The gate now runs **470 tests** (302 Rust + 168 frontend; 5 Rust tests are
ignored manual benchmarks or environment-specific checks). At the 100x target
of 67.83-71.90 ms, each test would have 144-153 us including guard, lint,
build, compilation and both Lean models. `cargo fmt --check` alone takes
262-267 ms, 3.6-3.9 times the entire gate target; `clippy` alone takes
135-157 ms; `guards.py` takes 463-474 ms; `scripts/models.sh` takes
1.40-1.47 s; `npm run lint` takes 1.103-1.107 s; `npm run build` takes
2.858-2.880 s; the Rust test run takes 3.137-3.184 s. Even making every test
free would leave the gate above its 100x target. The release build target of
954 ms is about one hundredth of the measured 95.4 s rustc/link/WebKit build.

### Why 100x faster is impossible, formally

Amdahl's law: if a fraction of a workload has a fixed cost `F`, the optimized
time cannot be below `F`. If the current time is `T`, 100x faster requires
`T/100 >= F`, or `F <= T/100`. In the tables above the fixed floor is already
above `T/100` on the dominant paths of all three layers:

- **Product:** WebKit window creation and paint (1.28-2.31 ms / 11.4-12.9 ms
  targets vs 128-231 ms / 1141-1291 ms actual), fork/exec + PTY (8.7-10.3 us
  target vs 0.87-1.03 ms), the SQLite/FTS prepare/step and mutexes
  (1.37-1.56 us and 28.6-31.7 us targets vs 0.137-0.156 ms and
  2.858-3.171 ms), the log-tail syscall (0.69-0.97 us target), the Home
  Audit's three 1.5 s discovery windows (20-26 ms target), the WiFi helper
  process boundary (0.13-0.19 ms target vs 13-19 ms), the real injection probe
  (9.055 s vs 90.55 ms target) and the 10 s capture window (vs 100 ms target).
- **Doctor:** external `--version` processes for installed tools, adapter
  sysfs reads (1.382-2.186 ms), the mutex/function-call floor of settings,
  trusted `ip` queries for audit scope, and sudo + helper startup.
- **Tests:** rustfmt, clippy, Python startup, Node startup, cargo, the compiler,
  release linking and two Lean model typechecks. These run once per gate
  regardless of test count.

Only paths whose fixed floor is negligible can beat 100x. The only such
observed comparison remains the fixed-window log tail relative to a full-file
read (49-57x across paired runs at 8 MB, growing with file size), which is an
alternative implementation, not 100x faster than the current tail. The
release build target is 954 ms while the actual toolchain/link step is 95.4 s,
and the gate target is smaller than `cargo fmt --check` alone. A micro
operation could be rewritten in theory, but the product, Doctor and gate are
dominated by floors outside the rewritten code.

### Why "100x safer" is not a statement

Security is a partial order over threats and properties, not a ratio scale. The
trusted computing base now includes Linux, 250 normal Rust packages (412
packages in `Cargo.lock` including build and dev dependencies), 144 dynamic
system libraries for the app (5 for the helper) including WebKitGTK,
JavaScriptCoreGTK, GTK, GLib, libsoup, libc, Wayland/X11, SQLite, Rust std, the
root-owned `crucible-helper` binary, Linux network namespaces,
cfg80211/mac80211 and the MT7612U driver/firmware, NetworkManager,
sudo/pkexec, and external tools including Nmap, `ip`, `iw`, `rfkill`, `nmcli`,
`ethtool`, `openssl`, `airodump-ng`, `aireplay-ng` and `aircrack-ng`; Hydra and
Cameradar are registered optional tools and are absent on the reference host.
None is verified by this repository. The app's own code is now about 30.6k
Rust lines and 17.7k frontend lines inside that base (the Sprint 08 modules and pages
measured 2.5k Rust lines and 2.4k frontend lines, including the updated Arsenal
page and its CSS). Sprint 08 adds build-embedded
Arsenal template content, a gated command runner, exact Hydra and Cameradar
argv validation, RTSP userinfo stripping, and a report builder that reads job
logs, CVE runs, audits, handshakes and Arsenal runs and writes private 0600
files. Hydra and Cameradar add external tool surface when installed; the
report path adds a file-reading/writing data boundary. That is not a monotone
safety improvement.

A 100x risk reduction would require a complete threat model and a verified
trusted computing base, and it would still fail against an adversary who
chooses a new strategy. A change that removes one class of root-code or
network-abuse risk can be worth everything in one threat model and nothing in
another; counting findings can be gamed by renaming them. The app intentionally
executes network tools, moves radios and talks to LAN devices; removing that
capability would make it safer and useless.

What is provable is categorical: no generic root runner, no shell, strict CSP,
argv-only execution, no `unsafe`, private 0600/0700 settings/logs/journal/
captures, bounded output/requests/timeouts/captures, helper UID drop and
capability bounding, wiphy-only namespace move, target-only rfkill, regulatory
watchdog/restore, no global `pkill`/`airmon-ng check kill`, shared-adapter
explicit opt-in and transient monitor cleanup, capability matrix hiding
unproven actions, Destructive gate for deauth/WPS, bounded targeted deauth
with broadcast off by default, WPS/PIN redaction, masked adapter MACs in UI,
URL userinfo rejection, process-tree termination, one Safety Mode boundary,
audit level ceiling, destructive home-audit content refused, per-device
intrusive opt-in gated in Rust and Lean, one scope guard that rejects
public/CGNAT/link-local/VPN/loopback/wide targets, gateway containment,
one-attestation scope declaration, off-link ONVIF/UPnP target rejection, XML
entity/XXE rejection, no redirects or body storage in CVE checks,
in-scope-only probes, link-loss cancellation with no auto-resume, search that
never indexes MAC/OUI/serial, share-report redaction at build time, and
migrations that preserve v3/v4/v5 rows. Sprint 08 adds: Arsenal variables are
typed and substituted into one argv element, a template run requires explicit
confirmation and a live Safety Mode check, Hydra/Cameradar jobs must match
Crucible's exact argv shape in `run_job`, RTSP userinfo is stripped, and the
project report removes handshake passphrases/SSIDs/BSSIDs and secret argv
values when redacted while files use `create_new` 0600. Those are invariants
with tests, not a multiplier.

### Why zero bugs, zero errors and zero warnings cannot be proven

Rice's theorem: every non-trivial semantic property of partial computable
functions is undecidable. "This program is correct for all inputs" is
non-trivial; program equivalence is undecidable. A finite suite samples inputs.
The compiler, kernel, WebKit, hardware, firmware and external tools are
additional assumptions. "Zero errors" for all runtime inputs and "zero warnings"
for all future compilers and linters cannot be proven either; even compiler
diagnostics are finite checks against one toolchain and one set of flags.

At this commit the gate has **zero known failing checks and zero known
compiler/lint warnings**: `scripts/test.sh` is green, release build has no
warnings, clippy runs with `-D warnings`, ESLint with `--max-warnings 0`,
`cargo fmt --check` passes, and `scripts/models.sh` typechecks both Lean models.
That is a statement about the checks that ran, not a universal zero.

This is empirical, not only theoretical. Before Sprint 07, four bugs escaped
green gates: the M2A raw-stdout Nuclei bug, ten M2B audit findings (one medium
and nine low), the M2.5 stale `included` bug, and the Sprint 06 schema-v3
migration crash (`CREATE INDEX jobs_audit_idx` before `audit_id`). Sprint 07
added five defects that the unit suite alone did not catch until real
hardware/app/lab testing; all were fixed and locked before the final gate and
CI. Sprint 08 added two defects caught during development and before the final
gate: template and target validation trimmed trailing control characters
(`PORT="80\n"` was accepted until the variable validation test;
`127.0.0.1\n` was accepted by Hydra/Cameradar target validation), and the Hydra
IPv6 plan produced `ssh://[::1]:22` that its own `validate_job_args` rejected.
Both were fixed and locked with
`variable_values_are_validated_and_never_split_arguments`,
`plan_validates_the_target_and_builds_exact_args`, and the IPv6 assertion in
`plan_validates_single_credentials_and_service_url`.

The 302 Rust and 168 frontend tests establish zero known failing checks at
this commit, not zero bugs for all inputs. A green gate is evidence, not a
proof.

### What can be guaranteed

- Budgets: Doctor cold <= 50 ms (measured 23.42-26.44 ms) and warm <= 5 ms
  (1.92-2.38 ms); terminal open <= 2 ms (0.87-1.03 ms); DB list <= 5 ms
  (0.137-0.156 ms); FTS <= 50 ms (2.858-3.171 ms); log tail <= 1 ms
  (0.069-0.097 ms); WiFi helper self-check 13-19 ms is a privileged boundary,
  not a latency budget.
- Startup in headless Sway software rendering: 128-156 ms window and
  1141-1197 ms paint warm on schema v6; the v4-to-v6 migration run measured
  231 ms window and 1291 ms paint (overall 128-231 ms window, 1141-1291 ms
  paint). The earlier Hyprland run measured 155-192 ms window and 618-682 ms
  paint; the first-content budget is a target for the reference Hyprland host,
  not headless software rendering.
- Home Audit synthetic `/24` scan stage: 2.028-2.553 s across persisted
  Safe/Intrusive/retest runs, well under the 10-minute budget; link-loss abort
  in 2.754 s with partial evidence kept. The audit code is unchanged from
  Sprint 06; no live audit was rerun in this proof.
- WiFi real proof: isolated MT7612U session with `wlo1` route/gateway intact;
  monitor channel 6; injection probe passed in 9.055 s; 10 s capture stored
  private 0600 PCAP/CSV; MAC change/restore; clean stop restored NetworkManager,
  managed type and `wlo1`; kill -9 + relaunch recovered namespace/journal
  automatically; hwsim lab handshake verified and cracked to
  `cruciblelabpass` (`docs/proof/sprint-07-wifi.md`). Not rerun here.
- M4A real app proof: Arsenal `tcp-port-check` resolved and ran
  `nmap -sT -Pn -n -p 18080 127.0.0.1` against a loopback fixture after the
  review checkbox, job exit 0, `18080/tcp open`, `arsenal_runs` persisted;
  redacted Hydra/Cameradar plans rendered; redacted project report saved with
  2 evidence items and matching SHA-256 hashes
  (`docs/proof/sprint-08-m4a.md`).
- Categorical security invariants listed above, with tests for template
  validation/confirmation/mode gates, exact Hydra/Cameradar argv, RTSP
  userinfo stripping, report redaction and private exclusive files.
- Quality evidence: 302 Rust + 168 frontend tests (470 total), Lean Safety
  mode, audit model (780-line differential) and WiFi model (336-line
  differential), twelve CVE entries, two Arsenal templates and thirteen
  variants x three fixtures, real Home Audit `/24` runs in
  `plan/sprint-05.md` and `plan/sprint-06.md`, real WiFi proof in
  `docs/proof/sprint-07-wifi.md`, M4A proof in
  `docs/proof/sprint-08-m4a.md`, screenshots `docs/screenshots/m4a-arsenal.png`,
  `docs/screenshots/m4a-hydra.png`, `docs/screenshots/m4a-cameradar.png` and
  `docs/screenshots/m4a-reports.png`, CI green, zero known gate warnings.
- Residual risk: Linux/WebKit/SQLite/NetworkManager/cfg80211/USB WiFi
  firmware/external tools and root helper; Hydra and Cameradar absent on the
  reference host; full mutation report not completed (Tauri rebuild cost),
  Lean not installed in CI, real RF deauth/WPS and physical shared-adapter
  mode not rerun, full IEEE OUI database and token-bucket timing still
  pending. The Home Audit timing is from persisted synthetic events because
  the audit code is unchanged.

### Reproduce

```sh
scripts/bench.sh
scripts/bench-sprint2.sh
scripts/test.sh
npm run lint
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --all-features -- -D warnings
python3 scripts/guards.py
scripts/models.sh
npx tauri build --no-bundle
```

Startup was measured with `/tmp/proof-startup-s8.sh` on a headless Sway output.
The migration set copied `/tmp/s6-proof/state/data` (schema v4) to
`/tmp/crucible-ui-v4`; the first run migrated it to v6 (231 ms window,
1291 ms paint) and the next two measured 128-133 ms window, 1141-1163 ms paint.
The warm set on `/tmp/crucible-ui` (schema v6) measured 145-156 ms window,
1171-1197 ms paint. The Home Audit timing comes from the persisted events of
the synthetic `10.60.0.0/24` runs in `/tmp/s6-proof`; its fixtures are in
`scripts/audit_fixture.py`. WiFi timings and behavior come from
`docs/proof/sprint-07-wifi.md`.

## Proof run: product, Doctor and tests, after Sprint 09 (M4 Metasploit normal and lab profiles)

Date: 2026-12-16. Code at `0d0aaae` (Sprint 09 feature code `e46b939`,
CI record `0d0aaae`); this proof document follows that code. The measurements
were taken on the working tree with the same source, after the Sprint 09 gate
and both CI runs were green: feature run 49837516695 green in 3m22s on
`e46b939`, and CI record run 49838338525 green in 4m44s on `0d0aaae`. CI run
49845024245 is green in 3m32s on proof commit `14c72df`. This section
supersedes the post-Sprint-08 numbers above.

Environment: the same Arch/Omarchy reference host. Startup is the release
binary (10,134,120 bytes, SHA-256
`2deb8f1042a9cdd02cf55d41f7e4346629fdf71540a7561690a9bf87c6871be5`,
`npx tauri build --no-bundle`, no warnings, 99,374 ms) in a headless Sway
output at 1920x1080 with software rendering. Window mapping is polled with
`swaymsg`, the first painted frame with `grim` and `identify`. Benchmarks are
warm release-mode tests; ranges are three runs unless stated. The helper was
2,977,512 bytes at `src-tauri/target/release/crucible-helper`; the installed
root helper at `/usr/lib/crucible/crucible-helper` was the manually installed
Sprint 07 binary. During this rerun the `sudo` timestamp had expired, so
`sudo -n true` failed closed (status 1, password required) in 8-9 ms and the
helper self-check was measured directly as the user in 2 ms instead of through
sudo.

Startup used two data sets. The migration set copied the Sprint 06 schema-v4
`/tmp/s6-proof` database into `/tmp/crucible-ui-v4-s9`; its first run migrated
it to schema v7 (171 ms window, 1192 ms paint) and the next two runs were warm.
The second set used `/tmp/crucible-ui` copied into `/tmp/crucible-ui-warm-s9`;
one unmeasured run migrated that schema-v6 database to v7, then all three
measured runs were warm schema-v7 runs. The Home Audit scan timing is
unchanged from Sprint 06 and comes from the persisted events of the synthetic
`10.60.0.0/24` runs in `/tmp/s6-proof`; the audit code did not change in
Sprint 08 or Sprint 09. WiFi injection and capture values are unchanged from
the Sprint 07 real MT7612U proof in `docs/proof/sprint-07-wifi.md`. The
release build must be rebuilt with `npx tauri build --no-bundle` after the
`cargo test --release` benchmarks and before the startup measurement:
`cargo test --release` rebuilds `target/release/crucible` without the Tauri CLI
frontend embedding and that binary tries `devUrl` (`localhost:1420`) instead
of the bundled frontend.

### Product

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| first window mapped | 133-171 ms | 1.33-1.71 ms | WebKit/GTK window creation; migration set includes v4 to v7 |
| first painted frame | 1138-1219 ms | 11.38-12.19 ms | WebKit layout, paint and compositing |
| terminal open + close | 0.660-0.796 ms | 6.60-7.96 us | fork/exec + PTY allocation |
| `list_jobs` (10k jobs, 50 rows) | 0.134-0.143 ms | 1.34-1.43 us | one indexed SQLite query + mutex |
| FTS search (10k documents) | 2.868-3.063 ms | 28.68-30.63 us | FTS tokenizer + query + mutex |
| job log tail (8 MB, 100 lines) | 0.048-0.073 ms | 0.48-0.73 us | 64 KiB window open/seek/read/close |
| same 8 MB, full read | 3.407-4.759 ms | 34.07-47.59 us | linear read of the whole file |
| Home Audit scan stage (synthetic /24) | 2.028-2.553 s | 20.28-25.53 ms | three concurrent 1.5 s discovery windows + probes |
| `crucible-helper self-check` (direct user run) | 2 ms | 0.02 ms | process spawn + exec |
| `sudo -n true` (timestamp expired) | 8-9 ms (status 1) | 0.08-0.09 ms | sudo/polkit path + process spawn |
| WiFi injection probe on MT7612U (unchanged) | 9.055 s | 90.55 ms | bounded 30-try probe runtime |
| WiFi capture (unchanged) | 10 s requested | 100 ms | deliberate bounded observation window |

The window target is below the cost of creating and painting a WebKit window
before the first Crucible frame. The paint target is roughly one hundredth of
the measured frame. The terminal target is 6.6-8.0 us, below one `/usr/bin/true`
spawn (1 ms); the DB list target (1.34-1.43 us) is below one sysfs
open/read/close (1.646-1.681 us); the FTS target (28.7-30.6 us) is below a
simple indexed SQLite list query (134-143 us); the log-tail target is below one
open/seek/read/close sequence.

At 8 MB the fixed-window tail is 65-75x faster than reading the whole file
across paired runs (47-99x using run extremes: max full read / min tail =
99.1x, min full read / max tail = 46.7x), and the ratio grows with file size,
but that is an implementation comparison, not 100x faster than the current
tail itself. It still does not reach 100x at this size in this run.

The Home Audit scan contains three concurrent 1500 ms discovery windows
(mDNS, SSDP and ONVIF), already 59-74 times the 100x target before Nmap, HTTP,
TLS, RTSP or ONVIF probes. The real injection probe and a requested 10 s
capture have their own deliberate runtime; their 100x targets are below tool
startup and the observation window semantics. The direct helper self-check
target of 0.02 ms is below a single `/usr/bin/true` spawn (1 ms) and the helper
self-check itself (2 ms); the sudo-invoked path is a privileged boundary, not
a latency budget.

### Doctor

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| `doctor.build_report` cold | 10.908-11.243 ms | 109-112 us | version probes for 6 installed tools (15 registry entries) + adapter/sysfs collection |
| `doctor.build_report` warm | 1.275-1.406 ms | 12.75-14.06 us | adapter/sysfs collection + version cache |
| `tools.detect_all` cold | 10.083-12.785 ms | 101-128 us | process spawn per installed tool |
| `tools.detect_all` warm | 0.066-0.104 ms | 0.66-1.04 us | in-memory cache lookup |
| `adapters.collect` | 1.208-1.334 ms | 12.08-13.34 us | directory + sysfs reads |
| `settings.get` median | 0.0001 ms | 1 ns | function call + mutex |
| one `/usr/bin/true` spawn | 1 ms | 10 us | kernel fork/exec |
| one `nmap --version` | 4-8 ms | 40-80 us | external binary startup |
| one sysfs open/read/close | 1.646-1.681 us | 0.016-0.017 us | kernel + filesystem |
| one `ip -4` query | 2-12 ms | 20-120 us | external binary startup |
| one `sudo -n true` | 8-9 ms | 0.08-0.09 ms | sudo/polkit path + process spawn |
| `crucible-helper self-check` (direct user run) | 2 ms | 0.02 ms | process spawn + exec |

Cold Doctor cannot reach 109-112 us because one `/usr/bin/true` costs 1 ms
(8.9-9.2 times the whole target), one `nmap --version` costs 4-8 ms and the
installed-tool probes themselves run in that cold path. Cold tool detection
cannot either, for the same spawn floor. Warm Doctor cannot reach 12.8-14.1 us
because `adapters.collect` alone costs 1.208-1.334 ms and the warm cache only
removes the version probes, not adapter/sysfs collection. `settings.get` is
already a lock and clone; a 1 ns path is below the cost of the mutex and
function call. Audit scope also starts trusted `ip` processes; one query is
2-12 ms, already above the Home Audit scan target before any network probe.

Removing the external probes, adapter evidence or root helper boundary would
make the Doctor faster and useless. The fixed floor is the evidence itself.

### Tests

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| full `scripts/test.sh` gate (warm) | 7856-8525 ms | 78.56-85.25 ms | guards + lint + build + compile + Lean models |
| release build (`npx tauri build --no-bundle`) | 99374 ms | 993.74 ms | rustc/link + WebKit release build |
| `guards.py` alone | 500-522 ms | 5.00-5.22 ms | Python startup + file scan + pack/Arsenal/MSF guards |
| `npm run lint` | 1218-1256 ms | 12.18-12.56 ms | Node startup + ESLint |
| `npm run build` | 3222-3335 ms | 32.22-33.35 ms | Node startup + Vite/TypeScript |
| Rust test run | 3341-3497 ms | 33.41-34.97 ms | cargo + 317 Rust tests + Lean differentials |
| `scripts/models.sh` | 1766-1868 ms | 17.66-18.68 ms | Lean typecheck of both models |
| `cargo fmt --check` | 292-317 ms | 2.92-3.17 ms | rustfmt process |
| `cargo clippy -D warnings` | 150-188 ms | 1.50-1.88 ms | cargo + rustc |
| one `python3 -c pass` | 18-25 ms | 0.18-0.25 ms | Python startup |
| one `node -e 0` | 28-38 ms | 0.28-0.38 ms | Node startup |
| one `cargo --version` | 7-9 ms | 0.07-0.09 ms | cargo startup |

The gate now runs **500 tests** (317 Rust + 183 frontend; 5 Rust tests are
ignored manual benchmarks or environment-specific checks). At the 100x target
of 78.56-85.25 ms, each test would have 157-171 us including guard, lint,
build, compilation and both Lean models. `cargo fmt --check` alone takes
292-317 ms, 3.4-4.0 times the entire gate target; `clippy` alone takes
150-188 ms; `guards.py` takes 500-522 ms; `scripts/models.sh` takes
1.77-1.87 s; `npm run lint` takes 1.22-1.26 s; `npm run build` takes
3.22-3.34 s; the Rust test run takes 3.34-3.50 s. Even making every test free
would leave the gate above its 100x target. The release build target of 994 ms
is about one hundredth of the measured 99.4 s rustc/link/WebKit build.

### Why 100x faster is impossible, formally

Amdahl's law: if a fraction of a workload has a fixed cost `F`, the optimized
time cannot be below `F`. If the current time is `T`, 100x faster requires
`T/100 >= F`, or `F <= T/100`. In the tables above the fixed floor is already
above `T/100` on the dominant paths of all three layers:

- **Product:** WebKit window creation and paint (1.33-1.71 ms / 11.38-12.19 ms
  targets vs 133-171 ms / 1138-1219 ms actual), fork/exec + PTY (6.6-8.0 us
  target vs 0.660-0.796 ms), the SQLite/FTS prepare/step and mutexes
  (1.34-1.43 us and 28.7-30.6 us targets vs 0.134-0.143 ms and
  2.868-3.063 ms), the log-tail syscall (0.48-0.73 us target), the Home
  Audit's three 1.5 s discovery windows (20.28-25.53 ms target), the helper
  process boundary (0.02 ms target vs 2 ms direct, 8-9 ms sudo floor), the
  real injection probe (9.055 s vs 90.55 ms target) and the 10 s capture
  window (vs 100 ms target).
- **Doctor:** external `--version` processes for installed tools, adapter
  sysfs reads (1.208-1.334 ms), the mutex/function-call floor of settings,
  trusted `ip` queries for audit scope, and sudo/helper startup.
- **Tests:** rustfmt, clippy, Python startup, Node startup, cargo, the compiler,
  release linking and two Lean model typechecks. These run once per gate
  regardless of test count.

Only paths whose fixed floor is negligible can beat 100x. The only such
observed comparison remains the fixed-window log tail relative to a full-file
read (65-75x across paired runs at 8 MB, growing with file size), which is an
alternative implementation, not 100x faster than the current tail. The
release build target is 994 ms while the actual toolchain/link step is 99.4 s,
and the gate target is smaller than `cargo fmt --check` alone. A micro
operation could be rewritten in theory, but the product, Doctor and gate are
dominated by floors outside the rewritten code.

### Why "100x safer" is not a statement

Security is a partial order over threats and properties, not a ratio scale. The
trusted computing base now includes Linux, 253 normal Rust packages (416
packages in `Cargo.lock` including build and dev dependencies), 144 dynamic
system libraries for the app (5 for the helper) including WebKitGTK,
JavaScriptCoreGTK, GTK, GLib, libsoup, libc, Wayland/X11, SQLite, Rust std, the
root-owned `crucible-helper` binary, Linux network namespaces,
cfg80211/mac80211 and the MT7612U driver/firmware, NetworkManager,
sudo/pkexec, and external tools including Nmap, `ip`, `iw`, `rfkill`, `nmcli`,
`ethtool`, `openssl`, `airodump-ng`, `aireplay-ng` and `aircrack-ng`; Hydra,
Cameradar, `msfconsole` and `msfvenom` are registered optional tools and are
absent on the reference host. None is verified by this repository. The app's
own code is now about 33.6k Rust lines and 20.4k frontend lines inside that
base (the Sprint 09 Metasploit modules and pages measured 2,177 Rust lines and
2,490 frontend lines including tests and CSS). Sprint 09 adds raw PTY program
opening with a transcript, terminal event buffering, fixed `-q -x` module and
session calls with parsers, user module installation from folders, `.rb` files
and `.zip` archives through a new direct `zip` 2.6.1 dependency (deflate only,
which grows the normal Rust package count by 3 and the lock by 4), msfvenom
allowlists and exact argv with private payload output and SHA-256 history, a
loopback lab HTTP fixture with private state, lab session transcript/code
storage and schema v7. The `zip` archive path adds decompression and parsing
surface; raw console exposes an unfiltered external framework; the lab fixture
adds a listening socket and file-backed state. That is not a monotone safety
improvement.

A 100x risk reduction would require a complete threat model and a verified
trusted computing base, and it would still fail against an adversary who
chooses a new strategy. A change that removes one class of root-code or
network-abuse risk can be worth everything in one threat model and nothing in
another; counting findings can be gamed by renaming them. The app intentionally
executes network tools, moves radios and talks to LAN devices; removing that
capability would make it safer and useless.

What is provable is categorical: no generic root runner, no shell, strict CSP,
argv-only execution, no `unsafe`, private 0600/0700 settings/logs/journal/
captures, bounded output/requests/timeouts/captures, helper UID drop and
capability bounding, wiphy-only namespace move, target-only rfkill, regulatory
watchdog/restore, no global `pkill`/`airmon-ng check kill`, shared-adapter
explicit opt-in and transient monitor cleanup, capability matrix hiding
unproven actions, Destructive gate for deauth/WPS, bounded targeted deauth
with broadcast off by default, WPS/PIN redaction, masked adapter MACs in UI,
URL userinfo rejection, process-tree termination, one Safety Mode boundary,
audit level ceiling, destructive home-audit content refused, per-device
intrusive opt-in gated in Rust and Lean, one scope guard that rejects
public/CGNAT/link-local/VPN/loopback/wide targets, gateway containment,
one-attestation scope declaration, off-link ONVIF/UPnP target rejection, XML
entity/XXE rejection, no redirects or body storage in CVE checks,
in-scope-only probes, link-loss cancellation with no auto-resume, search that
never indexes MAC/OUI/serial, share-report redaction at build time, and
migrations that preserve v3/v4/v5/v6 rows. Sprint 08 adds: Arsenal variables
are typed and substituted into one argv element, a template run requires
explicit confirmation and a live Safety Mode check, Hydra/Cameradar jobs must
match Crucible's exact argv shape in `run_job`, RTSP userinfo is stripped, and
the project report removes handshake passphrases/SSIDs/BSSIDs and secret argv
values when redacted while files use `create_new` 0600. Sprint 09 adds:
Metasploit content is schema-validated and embedding-guarded; `msf.rs` has no
Safety Mode gate and carries an explicit no-filter/never-run user module
warning; raw console uses the resolved binary with fixed empty argv and a
scrubbed environment; module/session calls use fixed `-q -x` strings and
bounded output; user module archives reject traversal, symlinks and
oversize/duplicate/non-`.rb` entries and install private 0600 files without
running them; msfvenom exact argv and payload/format/host/port allowlists are
validated in `run_job` and output is restricted to the private `payloads`
directory; lab sessions refuse public IPs, host interfaces and mismatched
ports before storing a row, reset clears target state only, replay keeps the
earlier transcript/code and gets a new run id; schema v7 migrates v6 without
losing rows; terminal output is buffered replay-once so fast sessions do not
lose data. Those are invariants with tests, not a multiplier.

### Why zero bugs, zero errors and zero warnings cannot be proven

Rice's theorem: every non-trivial semantic property of partial computable
functions is undecidable. "This program is correct for all inputs" is
non-trivial; program equivalence is undecidable. A finite suite samples inputs.
The compiler, kernel, WebKit, hardware, firmware and external tools are
additional assumptions. "Zero errors" for all runtime inputs and "zero warnings"
for all future compilers and linters cannot be proven either; even compiler
diagnostics are finite checks against one toolchain and one set of flags.

At this commit the gate has **zero known failing checks and zero known
compiler/lint warnings**: `scripts/test.sh` is green, release build has no
warnings, clippy runs with `-D warnings`, ESLint with `--max-warnings 0`,
`cargo fmt --check` passes, and `scripts/models.sh` typechecks both Lean models.
That is a statement about the checks that ran, not a universal zero.

This is empirical, not only theoretical. Before Sprint 07, four bugs escaped
green gates: the M2A raw-stdout Nuclei bug, ten M2B audit findings (one medium
and nine low), the M2.5 stale `included` bug, and the Sprint 06 schema-v3
migration crash (`CREATE INDEX jobs_audit_idx` before `audit_id`). Sprint 07
added five defects that the unit suite alone did not catch until real
hardware/app/lab testing; all were fixed and locked before the final gate and
CI. Sprint 08 added two defects caught during development and before the final
gate: template and target validation trimmed trailing control characters
(`PORT="80\n"` was accepted until the variable validation test;
`127.0.0.1\n` was accepted by Hydra/Cameradar target validation), and the Hydra
IPv6 plan produced `ssh://[::1]:22` that its own `validate_job_args` rejected.
Both were fixed and locked with
`variable_values_are_validated_and_never_split_arguments`,
`plan_validates_the_target_and_builds_exact_args`, and the IPv6 assertion in
`plan_validates_single_credentials_and_service_url`. Sprint 09 added four
defects caught during development and the real-app proof before the final gate
and CI: the lazy Metasploit page lacked xterm/terminal CSS so the PTY rendered
blank; terminal output emitted before a React view subscribed was lost (fixed
with replay-once terminal buffering and `terminal-buffer.test.ts`); an
instant msfvenom job exited before `activePayloadRef` was set and left the
payload `running` (fixed by rechecking `listJobs` after setting the ref and
re-verified in the real app); and replay left the earlier session selected
while the Lab page still said there was no MSF lab profile/session store
(fixed by selecting the new replay session and correcting the copy). All were
fixed before the final gate; the terminal-buffer and page tests lock the
frontend cases and the real-app proof re-ran the other two.

The 317 Rust and 183 frontend tests establish zero known failing checks at
this commit, not zero bugs for all inputs. A green gate is evidence, not a
proof.

### What can be guaranteed

- Budgets: Doctor cold <= 50 ms (measured 10.91-11.24 ms) and warm <= 5 ms
  (1.28-1.41 ms); terminal open <= 2 ms (0.660-0.796 ms); DB list <= 5 ms
  (0.134-0.143 ms); FTS <= 50 ms (2.868-3.063 ms); log tail <= 1 ms
  (0.048-0.073 ms); the direct WiFi helper self-check is a privileged boundary,
  not a latency budget.
- Startup in headless Sway software rendering: 133-164 ms window and
  1138-1195 ms paint warm on schema v7; the v4-to-v7 migration run measured
  171 ms window and 1192 ms paint (overall 133-171 ms window, 1138-1219 ms
  paint). The earlier Hyprland run measured 155-192 ms window and 618-682 ms
  paint; the first-content budget is a target for the reference Hyprland host,
  not headless software rendering.
- Home Audit synthetic `/24` scan stage: 2.028-2.553 s across persisted
  Safe/Intrusive/retest runs, well under the 10-minute budget; link-loss abort
  in 2.754 s with partial evidence kept. The audit code is unchanged from
  Sprint 06; no live audit was rerun in this proof.
- WiFi real proof: isolated MT7612U session with `wlo1` route/gateway intact;
  monitor channel 6; injection probe passed in 9.055 s; 10 s capture stored
  private 0600 PCAP/CSV; MAC change/restore; clean stop restored NetworkManager,
  managed type and `wlo1`; kill -9 + relaunch recovered namespace/journal
  automatically; hwsim lab handshake verified and cracked to
  `cruciblelabpass` (`docs/proof/sprint-07-wifi.md`). Not rerun here.
- M4A real app proof: Arsenal `tcp-port-check` resolved and ran
  `nmap -sT -Pn -n -p 18080 127.0.0.1` against a loopback fixture after the
  review checkbox, job exit 0, `18080/tcp open`, `arsenal_runs` persisted;
  redacted Hydra/Cameradar plans rendered; redacted project report saved with
  2 evidence items and matching SHA-256 hashes
  (`docs/proof/sprint-08-m4a.md`).
- Sprint 09 real app proof (fake `msfconsole`/`msfvenom` in `/tmp` PATH; real
  binaries absent): raw console PTY displayed the banner/prompt and accepted
  typed input; live module browser showed fixture rows; msfvenom produced a
  21-byte 0600 payload verified with SHA-256
  `0b932baa3a6d060f46a18e520f1bf81236207a0e2f489cbb2baa0686617302bc` and a
  matching `sha256sum`; sessions listed one fixture row; a chosen `.rb` module
  installed privately 0600 with no job; the lab exercise target answered HTTP
  200 `CrucibleLab/1.0` requests:1, transcript 75 chars saved, reset removed
  target state, replay kept old transcript/code and created a new run id
  (`docs/proof/sprint-09-msf.md`, screenshots
  `docs/screenshots/m4-msf-normal.png`,
  `docs/screenshots/m4-msf-modules.png`, `docs/screenshots/m4-msf-lab.png`).
- Categorical security invariants listed above, with tests for template
  validation/confirmation/mode gates, exact Hydra/Cameradar/msfvenom argv,
  RTSP userinfo stripping, report redaction and private exclusive files,
  Metasploit content/wiring guards, private module/payload install, lab target
  guard/reset/replay and terminal event buffering.
- Quality evidence: 317 Rust + 183 frontend tests (500 total; 5 Rust ignored),
  Lean Safety mode, audit model (780-line differential) and WiFi model
  (336-line differential), twelve CVE entries, two Arsenal templates and four
  curated MSF presets plus two guided exercises, thirteen variants x three
  fixtures, real Home Audit `/24` runs in `plan/sprint-05.md` and
  `plan/sprint-06.md`, real WiFi proof in `docs/proof/sprint-07-wifi.md`,
  M4A proof in `docs/proof/sprint-08-m4a.md`, Sprint 09 proof in
  `docs/proof/sprint-09-msf.md`, screenshots `docs/screenshots/m4a-arsenal.png`,
  `docs/screenshots/m4a-hydra.png`, `docs/screenshots/m4a-cameradar.png`,
  `docs/screenshots/m4a-reports.png`, `docs/screenshots/m4-msf-normal.png`,
  `docs/screenshots/m4-msf-modules.png`, `docs/screenshots/m4-msf-lab.png`,
  CI green, zero known gate warnings.
- Residual risk: Linux/WebKit/SQLite/NetworkManager/cfg80211/USB WiFi
  firmware/external tools and root helper; Hydra, Cameradar, `msfconsole` and
  `msfvenom` absent on the reference host; the lab profile target is the
  app-owned loopback HTTP fixture rather than the M4B rootless Podman lab
  runner; raw msfconsole is unfiltered; the new direct `zip` dependency expands
  the TCB; full mutation report not completed (Tauri rebuild cost), Lean not
  installed in CI, real RF deauth/WPS and physical shared-adapter mode not
  rerun, full IEEE OUI database and token-bucket timing still pending. The Home
  Audit timing is from persisted synthetic events because the audit code is
  unchanged.

### Reproduce

```sh
scripts/bench.sh
scripts/bench-sprint2.sh
scripts/test.sh
npm run lint
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --all-features -- -D warnings
python3 scripts/guards.py
scripts/models.sh
npx tauri build --no-bundle
```

Startup was measured with `/tmp/proof-startup-s8.sh` on a headless Sway output.
The migration set copied `/tmp/s6-proof/state/data` (schema v4) to
`/tmp/crucible-ui-v4-s9`; the first run migrated it to v7 (171 ms window,
1192 ms paint) and the next two measured 148-153 ms window, 1166-1219 ms paint.
The warm set `/tmp/crucible-ui-warm-s9` was copied from `/tmp/crucible-ui`
(schema v6), migrated once unmeasured to v7, then measured at 133-164 ms window
and 1138-1195 ms paint. Rebuild the release with `npx tauri build --no-bundle`
after the release benchmark scripts and before measuring startup, because
`cargo test --release` overwrites `target/release/crucible` with a build that
points at `devUrl`. The Home Audit timing comes from the persisted events of
the synthetic `10.60.0.0/24` runs in `/tmp/s6-proof`; its fixtures are in
`scripts/audit_fixture.py`. WiFi timings and behavior come from
`docs/proof/sprint-07-wifi.md`.

## Proof run: product, Doctor and tests, after Sprint 10 (M4B rootless Podman lab foundation and pilots)

Date: 2026-12-16. Code at `f69881e` (Sprint 10 feature code `7f175e3`,
CI record `f69881e`); this proof document follows that code. The measurements
were taken on the working tree with the same source after the Sprint 10 gate
and both CI runs were green: feature run 49867183672 green in 4m53s on
`7f175e3`, and CI record run 49868344703 green in 3m34s on `f69881e`. CI run
49871532347 is green in 5m2s on proof commit `5f0b731`. This section
supersedes the post-Sprint-09 numbers above.

Environment: the same Arch/Omarchy reference host, now with rootless Podman
6.2.1 (systemd cgroups) installed and used by the M4B lab runner. Startup is
the release binary built with `npx tauri build --no-bundle` (120,536 ms, no
warning/error matches, 10,727,656 bytes, SHA-256
`8a242462899965973b96d0ee50a28c44936d9521a136f0c996ba940c8cc71a85`) in a
headless Sway output at 1920x1080 with software rendering. Window mapping is
polled with `swaymsg`, the first painted frame with `grim` and `identify`.
Benchmarks are warm release-mode tests; ranges are three runs unless stated.
The helper was 2,977,768 bytes at `src-tauri/target/release/crucible-helper`,
SHA-256 `67b09d3caa5f2871fffad94acfbee7846ccab91fe463b5cbe332eb94dd0893ff`;
the installed root helper at `/usr/lib/crucible/crucible-helper` remained the
manually installed older Sprint 07 binary (2,977,256 bytes, SHA-256
`4ec972e8af8bf738520895363e33384f17426c000200185c8b59b093b2ce94cb`). During
this rerun the `sudo` timestamp had expired, so `sudo -n true` failed closed
(status 1, password required) in 8-9 ms warm (31 ms on the first cold run) and
the helper self-check was measured directly as the user (2-9 ms; first run
cold 9 ms, warm 2 ms) instead of through sudo.

Startup used two data sets. The migration set copied the Sprint 06 schema-v4
`/tmp/s6-proof` database into `/tmp/crucible-ui-v4-s10`; its first run migrated
it to schema v8 (362 ms window, 1499 ms paint) and the next two measured
159 ms/1236 ms and 150 ms/1242 ms. The warm set
`/tmp/crucible-ui-warm-s10` was copied from `/tmp/crucible-ui` (schema v6);
one unmeasured run migrated that database to v8, then all three measured runs
were warm schema-v8 runs (135-165 ms window, 1227-1254 ms paint). The Home
Audit scan timing is unchanged from Sprint 06 and comes from the persisted
events of the synthetic `10.60.0.0/24` runs in `/tmp/s6-proof`; the audit code
did not change in Sprint 07, 08, 09 or 10. WiFi injection and capture values
are unchanged from the Sprint 07 real MT7612U proof in
`docs/proof/sprint-07-wifi.md`. The release build must be rebuilt with
`npx tauri build --no-bundle` after the `cargo test --release` benchmarks and
before the startup measurement: `cargo test --release` overwrites
`target/release/crucible` without the Tauri CLI frontend embedding and that
binary tries `devUrl` (`localhost:1420`) instead of the bundled frontend.

### Product

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| first window mapped | 135-362 ms (warm 135-165; v4-to-v8 first 362) | 1.35-3.62 ms | WebKit/GTK window creation; migration set includes v4 to v8 |
| first painted frame | 1227-1499 ms (warm 1227-1254; v4-to-v8 first 1499) | 12.27-14.99 ms | WebKit layout, paint and compositing |
| terminal open + close | 0.700-0.788 ms | 7.00-7.88 us | fork/exec + PTY allocation |
| `list_jobs` (10k jobs, 50 rows) | 0.139-0.164 ms | 1.39-1.64 us | one indexed SQLite query + mutex |
| FTS search (10k documents) | 3.179-3.239 ms | 31.79-32.39 us | FTS tokenizer + query + mutex |
| job log tail (8 MB, 100 lines) | 0.048-0.052 ms | 0.48-0.52 us | 64 KiB window open/seek/read/close |
| same 8 MB, full read | 3.231-3.866 ms | 32.31-38.66 us | linear read of the whole file |
| Home Audit scan stage (synthetic /24) | 2.028-2.553 s | 20.28-25.53 ms | three concurrent 1.5 s discovery windows + probes |
| `crucible-helper self-check` (direct user run) | 2-9 ms | 0.02-0.09 ms | process spawn + exec |
| `sudo -n true` (timestamp expired) | 8-9 ms warm (31 ms first), status 1 | 0.08-0.09 ms | sudo/polkit path + process spawn |
| WiFi injection probe on MT7612U (unchanged) | 9.055 s | 90.55 ms | bounded 30-try probe runtime |
| WiFi capture (unchanged) | 10 s requested | 100 ms | deliberate bounded observation window |

The window target is below the cost of creating and painting a WebKit window
before the first Crucible frame. The paint target is roughly one hundredth of
the measured frame. The terminal target is 7.0-7.9 us, below one `/usr/bin/true`
spawn (1-2 ms); the DB list target (1.39-1.64 us) is below one sysfs
open/read/close (median 2.175 us, 2.056-22.337 us); the FTS target
(31.8-32.4 us) is below a simple indexed SQLite list query (139-164 us); the
log-tail target is below one open/seek/read/close sequence.

At 8 MB the fixed-window tail is 67.3-74.3x faster than reading the whole file
across paired runs (62.1-80.5x using run extremes: max full read / min tail =
80.5x, min full read / max tail = 62.1x), and the ratio grows with file size,
but that is an implementation comparison, not 100x faster than the current
tail itself. It still does not reach 100x at this size in this run.

The Home Audit scan contains three concurrent 1500 ms discovery windows
(mDNS, SSDP and ONVIF), already 59-74 times the 100x target before Nmap, HTTP,
TLS, RTSP or ONVIF probes. The real injection probe and a requested 10 s
capture have their own deliberate runtime; their 100x targets are below tool
startup and the observation window semantics. The direct helper self-check
target of 0.02-0.09 ms is below a single `/usr/bin/true` spawn (1-2 ms) and
the helper self-check itself (2-9 ms); the sudo-invoked path is a privileged
boundary, not a latency budget.

### Doctor

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| `doctor.build_report` cold | 9.860-16.248 ms | 98.60-162.48 us | version probes for 6 installed tools (15 registry entries) + adapter/sysfs collection |
| `doctor.build_report` warm | 1.315-1.340 ms | 13.15-13.40 us | adapter/sysfs collection + version cache |
| `tools.detect_all` cold | 12.286-14.286 ms | 122.86-142.86 us | process spawn per installed tool |
| `tools.detect_all` warm | 0.077-0.092 ms | 0.77-0.92 us | in-memory cache lookup |
| `adapters.collect` | 1.259-1.460 ms | 12.59-14.60 us | directory + sysfs reads |
| `settings.get` median | 0.0001 ms | 1 ns | function call + mutex |
| one `/usr/bin/true` spawn | 1-2 ms | 10-20 us | kernel fork/exec |
| one `nmap --version` | 4-5 ms | 40-50 us | external binary startup |
| one sysfs open/read/close | median 2.175 us (2.056-22.337) | 0.0218 us | kernel + filesystem |
| one `ip -4 route show` query | 2-8 ms | 20-80 us | external binary startup |
| one `sudo -n true` | 8-9 ms warm (31 ms first) | 0.08-0.09 ms | sudo/polkit path + process spawn |
| `crucible-helper self-check` (direct user run) | 2-9 ms | 0.02-0.09 ms | process spawn + exec |

Cold Doctor cannot reach 98.6-162.5 us because one `/usr/bin/true` costs 1-2 ms
(6-20 times the whole target), one `nmap --version` costs 4-5 ms and the
installed-tool probes themselves run in that cold path. Cold tool detection
cannot either, for the same spawn floor. Warm Doctor cannot reach 13.15-13.40 us
because `adapters.collect` alone costs 1.259-1.460 ms and the warm cache only
removes the version probes, not adapter/sysfs collection. `settings.get` is
already a lock and clone; a 1 ns path is below the cost of the mutex and
function call. Audit scope also starts trusted `ip` processes; one query is
2-8 ms, already above the Home Audit scan target before any network probe.

Removing the external probes, adapter evidence or root helper boundary would
make the Doctor faster and useless. The fixed floor is the evidence itself.

### Tests

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| full `scripts/test.sh` gate (warm) | 11052-14543 ms | 110.52-145.43 ms | guards + lint + build + compile + Lean models |
| release build (`npx tauri build --no-bundle`) | 120536 ms | 1205.36 ms | rustc/link + WebKit release build |
| `guards.py` alone | 585-613 ms | 5.85-6.13 ms | Python startup + file scan + pack/Arsenal/MSF/lab guards |
| `npm run lint` | 1385-1409 ms | 13.85-14.09 ms | Node startup + ESLint |
| `npm run build` | 4109-4591 ms | 41.09-45.91 ms | Node startup + Vite/TypeScript |
| Rust test run | 6552-6833 ms | 65.52-68.33 ms | cargo + 329 Rust tests + Lean differentials |
| `scripts/models.sh` | 1791-1883 ms | 17.91-18.83 ms | Lean typecheck of both models |
| `cargo fmt --check` | 361-393 ms | 3.61-3.93 ms | rustfmt process |
| `cargo clippy -D warnings` | 157-205 ms | 1.57-2.05 ms | cargo + rustc |
| one `python3 -c pass` | 18-21 ms | 0.18-0.21 ms | Python startup |
| one `node -e 0` | 36-39 ms | 0.36-0.39 ms | Node startup |
| one `cargo --version` | 9 ms | 0.09 ms | cargo startup |

The gate now runs **523 tests** (329 Rust + 194 frontend; 12 Rust tests are
ignored manual benchmarks or environment-specific checks). At the 100x target
of 110.52-145.43 ms, each test would have 211-278 us including guard, lint,
build, compilation and both Lean models; the current run is about
21.1-27.8 ms per test. `cargo fmt --check` alone takes 361-393 ms, 2.5-3.6
times the entire gate target; `clippy` alone takes 157-205 ms (1.1-1.9x);
`guards.py` takes 585-613 ms (4.0-5.5x); `scripts/models.sh` takes
1.79-1.88 s (12.3-17.0x); `npm run lint` takes 1.38-1.41 s (9.5-12.7x);
`npm run build` takes 4.11-4.59 s (28.3-41.5x); the Rust test run takes
6.55-6.83 s (45.1-61.8x). Even making every test free would leave the gate
above its 100x target. The release build target of 1205 ms is about one
hundredth of the measured 120.5 s rustc/link/WebKit build.

### Why 100x faster is impossible, formally

Amdahl's law: if a fraction of a workload has a fixed cost `F`, the optimized
time cannot be below `F`. If the current time is `T`, 100x faster requires
`T/100 >= F`, or `F <= T/100`. In the tables above the fixed floor is already
above `T/100` on the dominant paths of all three layers:

- **Product:** WebKit window creation and paint (1.35-3.62 ms / 12.27-14.99 ms
  targets vs 135-362 ms / 1227-1499 ms actual), fork/exec + PTY
  (7.0-7.9 us target vs 0.700-0.788 ms), the SQLite/FTS prepare/step and mutexes
  (1.39-1.64 us and 31.8-32.4 us targets vs 0.139-0.164 ms and
  3.179-3.239 ms), the log-tail syscall (0.48-0.52 us target), the Home
  Audit's three 1.5 s discovery windows (20.28-25.53 ms target), the helper
  process boundary (0.02-0.09 ms target vs 2-9 ms direct, 8-9 ms sudo floor),
  the real injection probe (9.055 s vs 90.55 ms target) and the 10 s capture
  window (vs 100 ms target).
- **Doctor:** external `--version` processes for installed tools, adapter
  sysfs reads (1.259-1.460 ms), the mutex/function-call floor of settings,
  trusted `ip` queries for audit scope, and sudo/helper startup.
- **Tests:** rustfmt, clippy, Python startup, Node startup, cargo, the compiler,
  release linking and two Lean model typechecks. These run once per gate
  regardless of test count.

Only paths whose fixed floor is negligible can beat 100x. The only such
observed comparison remains the fixed-window log tail relative to a full-file
read (67-74x across paired runs at 8 MB, growing with file size), which is an
alternative implementation, not 100x faster than the current tail. The
release build target is 1205 ms while the actual toolchain/link step is 120.5 s,
and the gate target is smaller than `cargo fmt --check` alone. A micro
operation could be rewritten in theory, but the product, Doctor and gate are
dominated by floors outside the rewritten code.

### Why "100x safer" is not a statement

Security is a partial order over threats and properties, not a ratio scale. The
trusted computing base now includes Linux, 253 normal Rust packages (416
packages in `Cargo.lock` including build and dev dependencies), 144 dynamic
system libraries for the app (5 for the helper) including WebKitGTK,
JavaScriptCoreGTK, GTK, GLib, libsoup, libc, Wayland/X11, SQLite, Rust std, the
root-owned `crucible-helper` binary, Linux network namespaces,
cfg80211/mac80211 and the MT7612U driver/firmware, NetworkManager,
sudo/pkexec, external tools including Nmap, `ip`, `iw`, `rfkill`, `nmcli`,
`ethtool`, `openssl`, `airodump-ng`, `aireplay-ng` and `aircrack-ng`, and now
rootless Podman 6.2.1 with its container stack (netavark, conmon, crun, pasta,
rootlessport, nftables) plus the pinned lab images pulled for the proof
(`python:3.12-alpine`, `gcc:14-bookworm`, `php:8.4.26-apache`,
`vulhub/bash:4.3.0-with-httpd`). Hydra, Cameradar, `msfconsole` and
`msfvenom` are registered optional tools and are absent on the reference host.
None is verified by this repository. The app's own code is now about 39.6k
Rust lines and 23.0k frontend lines inside that base (the Sprint 10 lab runner,
content, UI and tests measured 5,395 Rust lines and 2,888 frontend lines
including tests and CSS; `content/lab` adds 84 files and 2,790 lines for 11
labs). Sprint 10 adds rootless Podman network/container lifecycle, inspect and
nft guards, cgroup limits, image digest approval and pull, local `--no-cache`
Containerfile builds (some build recipes invoke package managers or network
fetches), an embedded target shell via `podman exec -it`, an attacker
container execution path, orphan cleanup and schema v8. Those are new trusted
runtime and build surfaces; they are not a monotone safety improvement. No new
Cargo dependency was added (the package counts remain 253 normal / 416 lock).

A 100x risk reduction would require a complete threat model and a verified
trusted computing base, and it would still fail against an adversary who
chooses a new strategy. A change that removes one class of root-code or
network-abuse risk can be worth everything in one threat model and nothing in
another; counting findings can be gamed by renaming them. The app intentionally
executes network tools, moves radios, talks to LAN devices and now runs
disposable containers; removing that capability would make it safer and
useless.

What is provable is categorical: no generic root runner, no shell, strict CSP,
argv-only execution, no `unsafe`, private 0600/0700 settings/logs/journal/
captures, bounded output/requests/timeouts/captures, helper UID drop and
capability bounding, wiphy-only namespace move, target-only rfkill, regulatory
watchdog/restore, no global `pkill`/`airmon-ng check kill`, shared-adapter
explicit opt-in and transient monitor cleanup, capability matrix hiding
unproven actions, Destructive gate for deauth/WPS, bounded targeted deauth
with broadcast off by default, WPS/PIN redaction, masked adapter MACs in UI,
URL userinfo rejection, process-tree termination, one Safety Mode boundary,
audit level ceiling, destructive home-audit content refused, per-device
intrusive opt-in gated in Rust and Lean, one scope guard that rejects
public/CGNAT/link-local/VPN/loopback/wide targets, gateway containment,
one-attestation scope declaration, off-link ONVIF/UPnP target rejection, XML
entity/XXE rejection, no redirects or body storage in CVE checks,
in-scope-only probes, link-loss cancellation with no auto-resume, search that
never indexes MAC/OUI/serial, share-report redaction at build time, and
migrations that preserve v3/v4/v5/v6/v7 rows. Sprint 08 adds: Arsenal variables
are typed and substituted into one argv element, a template run requires
explicit confirmation and a live Safety Mode check, Hydra/Cameradar jobs must
match Crucible's exact argv shape in `run_job`, RTSP userinfo is stripped, and
the project report removes handshake passphrases/SSIDs/BSSIDs and secret argv
values when redacted while files use `create_new` 0600. Sprint 09 adds:
Metasploit content is schema-validated and embedding-guarded; `msf.rs` has no
Safety Mode gate and carries an explicit no-filter/never-run user module
warning; raw console uses the resolved binary with fixed empty argv and a
scrubbed environment; module/session calls use fixed `-q -x` strings and
bounded output; user module archives reject traversal, symlinks and
oversize/duplicate/non-`.rb` entries and install private 0600 files without
running them; msfvenom exact argv and payload/format/host/port allowlists are
validated in `run_job` and output is restricted to the private `payloads`
directory; lab sessions refuse public IPs, host interfaces and mismatched
ports before storing a row, reset clears target state only, replay keeps the
earlier transcript/code and gets a new run id; schema v7 migrates v6 without
losing rows; terminal output is buffered replay-once so fast sessions do not
lose data. Sprint 10 adds: lab content is schema-validated and
embedding-guarded; lab networks are `--internal --disable-dns` with
loopback-only published ports; targets run with `--cap-drop ALL`,
`no-new-privileges`, equal memory/swap, CPU/PID/nofile/tmpfs/runtime limits,
no host mounts/devices, a container-netns low-port sysctl and an inspect guard;
rootless-netns nft rules drop link-local egress and any discovered gateway; the
target guard rejects public IPs, host interfaces/IPs, the default gateway,
loopback and out-of-subnet targets; images are digest-pinned and
`--pull=never`, with explicit confirmed digest approval for pulls; local builds
run in a private 0600 scratch context with `--no-cache --pull=never`; exploit
scripts carry an env token/CIDR guard and run only in an ephemeral attacker
container on the lab network; reset removes containers/network/volumes/ports/
nft and replay preserves the old record/transcript with a new run id; orphan
cleanup is label-scoped; Safety Mode has no gate in `lab.rs`/`lab_content.rs`;
lab content guard rejects CC BY-NC-SA and missing warnings/tests/pins; the
embedded target shell is fixed-argv `podman exec -it` with a bounded
transcript. Those are invariants with tests, not a multiplier.

### Why zero bugs, zero errors and zero warnings cannot be proven

Rice's theorem: every non-trivial semantic property of partial computable
functions is undecidable. "This program is correct for all inputs" is
non-trivial; program equivalence is undecidable. A finite suite samples inputs.
The compiler, kernel, WebKit, hardware, firmware, container runtime and
external tools are additional assumptions. "Zero errors" for all runtime inputs
and "zero warnings" for all future compilers and linters cannot be proven
either; even compiler diagnostics are finite checks against one toolchain and
one set of flags.

At this commit the gate has **zero known failing checks and zero known
compiler/lint warnings**: `scripts/test.sh` is green, release build has no
warnings, clippy runs with `-D warnings`, ESLint with `--max-warnings 0`,
`cargo fmt --check` passes, and `scripts/models.sh` typechecks both Lean models.
That is a statement about the checks that ran, not a universal zero.

This is empirical, not only theoretical. Before Sprint 07, four bugs escaped
green gates: the M2A raw-stdout Nuclei bug, ten M2B audit findings (one medium
and nine low), the M2.5 stale `included` bug, and the Sprint 06 schema-v3
migration crash (`CREATE INDEX jobs_audit_idx` before `audit_id`). Sprint 07
added five defects that the unit suite alone did not catch until real
hardware/app/lab testing; all were fixed and locked before the final gate and
CI. Sprint 08 added two defects caught during development and before the final
gate: template and target validation trimmed trailing control characters
(`PORT="80\n"` was accepted until the variable validation test;
`127.0.0.1\n` was accepted by Hydra/Cameradar target validation), and the Hydra
IPv6 plan produced `ssh://[::1]:22` that its own `validate_job_args` rejected.
Both were fixed and locked with
`variable_values_are_validated_and_never_split_arguments`,
`plan_validates_the_target_and_builds_exact_args`, and the IPv6 assertion in
`plan_validates_single_credentials_and_service_url`. Sprint 09 added four
defects caught during development and the real-app proof before the final gate
and CI: the lazy Metasploit page lacked xterm/terminal CSS so the PTY rendered
blank; terminal output emitted before a React view subscribed was lost (fixed
with replay-once terminal buffering and `terminal-buffer.test.ts`); an
instant msfvenom job exited before `activePayloadRef` was set and left the
payload `running` (fixed by rechecking `listJobs` after setting the ref and
re-verified in the real app); and replay left the earlier session selected
while the Lab page still said there was no MSF lab profile/session store
(fixed by selecting the new replay session and correcting the copy). Sprint 10
added five defects caught during development, the live Podman proofs and the
real-app proof before the final gate and CI: the local build cache reused the
vulnerable `ENV VARIANT` layer for the patched image without `--no-cache` (so
the patched control actually ran the vulnerable app; fixed with `--no-cache`
and live patched-control assertions); `php:8.4.26-apache` could not bind port
80 under `--cap-drop ALL` (fixed with the container-netns
`net.ipv4.ip_unprivileged_port_start=0` sysctl and guard, preserving dropped
capabilities); rootless internal networks with `--disable-dns` assign
`10.42.<n>.1` to the first container and have no gateway, so rejecting/dropping
`.1` broke targets (fixed target guard and gateway-aware nft rules);
switching labs kept another lab's active session in the workbench (fixed by
filtering the workbench to the selected lab and adding a page test); and subnet
conflict retry only matched "already exists/overlap/conflict", missing Podman's
"already used" message (fixed with `network_conflict_message` and a test). All
were fixed before the final gate; live tests and page tests lock them.

The 329 Rust and 194 frontend tests establish zero known failing checks at
this commit, not zero bugs for all inputs. A green gate is evidence, not a
proof.

### What can be guaranteed

- Budgets: Doctor cold <= 50 ms (measured 9.86-16.25 ms) and warm <= 5 ms
  (1.315-1.340 ms); terminal open <= 2 ms (0.700-0.788 ms); DB list <= 5 ms
  (0.139-0.164 ms); FTS <= 50 ms (3.179-3.239 ms); log tail <= 1 ms
  (0.048-0.052 ms); the direct WiFi helper self-check is a privileged boundary,
  not a latency budget.
- Startup in headless Sway software rendering: 135-165 ms window and
  1227-1254 ms paint warm on schema v8; the v4-to-v8 migration set measured
  362 ms window and 1499 ms paint on its first run, then 150-159 ms window and
  1236-1242 ms paint (overall 135-362 ms window, 1227-1499 ms paint). The
  earlier Hyprland run measured 155-192 ms window and 618-682 ms paint; the
  first-content budget is a target for the reference Hyprland host, not
  headless software rendering.
- Home Audit synthetic `/24` scan stage: 2.028-2.553 s across persisted
  Safe/Intrusive/retest runs, well under the 10-minute budget; link-loss abort
  in 2.754 s with partial evidence kept. The audit code is unchanged from
  Sprint 06; no live audit was rerun in this proof.
- WiFi real proof: isolated MT7612U session with `wlo1` route/gateway intact;
  monitor channel 6; injection probe passed in 9.055 s; 10 s capture stored
  private 0600 PCAP/CSV; MAC change/restore; clean stop restored NetworkManager,
  managed type and `wlo1`; kill -9 + relaunch recovered namespace/journal
  automatically; hwsim lab handshake verified and cracked to
  `cruciblelabpass` (`docs/proof/sprint-07-wifi.md`). Not rerun here.
- M4A and Sprint 09 real app proofs remain in `docs/proof/sprint-08-m4a.md`
  and `docs/proof/sprint-09-msf.md`; not rerun here.
- Sprint 10 real app proof (`docs/proof/sprint-10-lab.md`): real rootless
  Podman 6.2.1 under headless Sway; 11-lab catalog and paths rendered; start
  vulnerable reflected-XSS target (`127.0.0.1:38227`, lab IP `10.42.100.1` in
  `10.42.100.0/24`), exploit `exploited` after 1 attempt, isolation probe all
  blocked/caps dropped, target shell opened with transcript saved, persistence
  marker removed with container on reset (podman ps/network empty, port
  refused), patched control `patched_held` after 2 attempts, replay created a
  new session/run id and kept the old record/transcript, and Shellshock digest
  review/approval pulled the pinned `vulhub/bash@sha256:1ee787c9...` image and
  recorded `lab_images`; screenshots `docs/screenshots/m4b-lab-catalog.png`,
  `m4b-lab-image-review.png`, `m4b-lab-workbench.png`, `m4b-lab-replay.png`
  and `m4b-lab-shell.png`. Live ignored Podman tests (serial
  `--test-threads=1`, 7 passed in 84.19 s) proved three pilots
  vulnerable/patched/isolation/reset, target shell PTY, PHP2Shell start (503 ms)
  and cgroup memory-hog containment (`exit 137`, `memory.events oom 1 /
  oom_kill 1`, container kept running; host `MemAvailable` min 7,360 MB of
  15,622 MB, max load 13.47 on 12 CPUs), and orphan cleanup.
- Categorical security invariants listed above, with tests for template
  validation/confirmation/mode gates, exact Hydra/Cameradar/msfvenom argv,
  RTSP userinfo stripping, report redaction and private exclusive files,
  Metasploit content/wiring guards, private module/payload install, lab target
  guard/reset/replay, terminal event buffering and Sprint 10 lab content/
  wiring/isolation/limits/licence guards and live Podman proofs.
- Quality evidence: 329 Rust + 194 frontend tests (523 total; 12 Rust ignored),
  Lean Safety mode, audit model (780-line differential) and WiFi model
  (336-line differential), twelve CVE entries, two Arsenal templates, four
  curated MSF presets plus two guided exercises, eleven lab content entries
  (84 files, 2,790 lines), thirteen variants x three fixtures, real Home Audit
  `/24` runs in `plan/sprint-05.md` and `plan/sprint-06.md`, real WiFi proof in
  `docs/proof/sprint-07-wifi.md`, M4A proof in
  `docs/proof/sprint-08-m4a.md`, Sprint 09 proof in
  `docs/proof/sprint-09-msf.md`, Sprint 10 proof in
  `docs/proof/sprint-10-lab.md`, screenshots `docs/screenshots/m4a-arsenal.png`,
  `m4a-hydra.png`, `m4a-cameradar.png`, `m4a-reports.png`,
  `m4-msf-normal.png`, `m4-msf-modules.png`, `m4-msf-lab.png`,
  `m4b-lab-catalog.png`, `m4b-lab-image-review.png`, `m4b-lab-workbench.png`,
  `m4b-lab-replay.png`, `m4b-lab-shell.png`, CI green, zero known gate
  warnings.
- Residual risk: Linux/WebKit/SQLite/NetworkManager/cfg80211/USB WiFi
  firmware/external tools/root helper; rootless Podman/netavark/conmon/crun/
  pasta/rootlessport/nft and the pulled container images expand the TCB;
  local lab build recipes can invoke package managers/network fetches; Hydra,
  Cameradar, `msfconsole` and `msfvenom` absent on the reference host; Tier 1
  CVE images beyond PHP2Shell start/cgroup containment and Shellshock digest
  pull were not exercised live, and Spring4Shell/React2Shell/Shellshock carry
  explicit `patchedRecipe` notes instead of a published pinned patched image;
  raw msfconsole is unfiltered; full mutation report not completed (Tauri
  rebuild cost), Lean not installed in CI, real RF deauth/WPS and physical
  shared-adapter mode not rerun, full IEEE OUI database and token-bucket timing
  still pending. The Home Audit timing is from persisted synthetic events
  because the audit code is unchanged.

### Reproduce

```sh
scripts/bench.sh
scripts/bench-sprint2.sh
scripts/test.sh
npm run lint
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --all-features -- -D warnings
python3 scripts/guards.py
scripts/models.sh
npx tauri build --no-bundle
cargo test --manifest-path src-tauri/Cargo.toml --lib lab::tests::live_podman -- --ignored --nocapture --test-threads=1
```

The benchmark scripts were run three times each sequentially (Doctor and
product tables); the floor commands were run three times each. Startup was
measured with `/tmp/proof-startup-s8.sh` on a headless Sway output. The
migration set copied `/tmp/s6-proof/state/data` (schema v4) to
`/tmp/crucible-ui-v4-s10`; the first run migrated it to v8 (362 ms window,
1499 ms paint) and the next two measured 159 ms/1236 ms and 150 ms/1242 ms.
The warm set `/tmp/crucible-ui-warm-s10` was copied from `/tmp/crucible-ui`
(schema v6), migrated once unmeasured to v8, then measured at 135-165 ms window
and 1227-1254 ms paint. Rebuild the release with `npx tauri build --no-bundle`
after the release benchmark scripts and before measuring startup, because
`cargo test --release` overwrites `target/release/crucible` with a build that
points at `devUrl`. The Home Audit timing comes from the persisted events of
the synthetic `10.60.0.0/24` runs in `/tmp/s6-proof`; its fixtures are in
`scripts/audit_fixture.py`. WiFi timings and behavior come from
`docs/proof/sprint-07-wifi.md`; Sprint 10 live proofs and real-app details are
in `docs/proof/sprint-10-lab.md`.

## Proof run: product, Doctor and tests, after Sprint 11 (M5A BLE/WhisperPair verification, simulator and GeoMac)

Date: 2026-12-16. Code at `e40eb65` (Sprint 11 feature code `5497ac0`,
CI record `e40eb65`); this proof document follows that code. The measurements
were taken on the working tree with the same source after the Sprint 11 gate
and both CI runs were green: feature run 49914887641 green in 5m13s on
`5497ac0`, and CI record run 49915982761 green in 5m13s on `e40eb65`. CI run
49920719191 is green in 3m49s on proof commit `4963e0b`. This section
supersedes the post-Sprint-10 numbers above.

Environment: the same Arch/Omarchy reference host with rootless Podman 6.2.1
and BlueZ 5.88 (`hci0`) installed; the Sprint 11 proof also pulled no new lab
images and ran the Fast Pair/lab chain proofs against the app's loopback
simulator, not a consumer accessory. Startup used the release binary built
with `npx tauri build --no-bundle` (139,838 ms, zero warning/error lines,
13,011,304 bytes, SHA-256
`067342f9b267f11e4cbdf77452730dd291a217d5c2b3de1e6048d15caf2eaef9`) in a
headless Sway output at 1920x1080 with software rendering. Window mapping was
polled with `swaymsg`; the first painted frame used `grim` and `identify`.
Benchmarks are warm release-mode tests; ranges are three runs unless stated.
The release helper was 2,977,768 bytes at
`src-tauri/target/release/crucible-helper`, SHA-256
`c2d7c0e7d1bdea2ae0920b1d32621d178e8270c5f3f17e95fbd5d5f5d311f618`; the
installed root helper at `/usr/lib/crucible/crucible-helper` remained the
manually installed older Sprint 07 binary (2,977,256 bytes). During this rerun
the `sudo` timestamp was again expired: `sudo -n true` failed closed (status 1,
password required) in 8 ms warm (33 ms on the first cold run), and the helper
self-check was measured directly as the user (2 ms warm, 10 ms on the first
cold run) instead of through sudo.

Startup used two data sets under `/tmp/opencode/proof-s11`. The migration set
copied the Sprint 06 schema-v4 `/tmp/s6-proof/state/data` into
`state-migrate`; its first run migrated it to schema v9 (174 ms window,
1257 ms paint) and the next two measured 142 ms/1229 ms and 152 ms/1218 ms
(overall 142-174 ms window, 1218-1257 ms paint; a busy first attempt missed
the window-mapping poll and was discarded and rerun fresh from the same v4
source). The warm set `state-warm` copied `/tmp/crucible-ui-warm-s10` (schema
v8); one unmeasured run migrated that database to v9, then the three measured
runs were warm schema-v9 runs (155-165 ms window, 1236-1285 ms paint). The
Home Audit timing is from the persisted synthetic `10.60.0.0/24` events in
`/tmp/s6-proof` because the audit code did not change in Sprint 07, 08, 09, 10
or 11: the three completed scans have `scan_started` to `scan_completed`
durations 2547 ms, 2553 ms and 2028 ms (range 2.028-2.553 s), and the
link-loss audit has `scan_started` to `link_lost` 2754 ms. WiFi injection and
capture values are unchanged from the Sprint 07 real MT7612U proof in
`docs/proof/sprint-07-wifi.md`. The release build must be rebuilt with
`npx tauri build --no-bundle` after the `cargo test --release` benchmarks and
before the startup measurement: `cargo test --release` overwrites
`target/release/crucible` with a build that points at `devUrl`
(`localhost:1420`) instead of the bundled frontend.

### Product

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| first window mapped | 142-174 ms migration (v4-to-v9 first 174), warm v9 155-165 ms | 1.42-1.74 ms / 1.55-1.65 ms | WebKit/GTK window creation; migration set includes v4 to v9 |
| first painted frame | 1218-1257 ms migration (first 1257), warm v9 1236-1285 ms | 12.18-12.57 ms / 12.36-12.85 ms | WebKit layout, paint and compositing |
| terminal open + close | 0.742-1.403 ms (run 1 1.403; runs 2-3 0.742, 0.826) | 7.42-14.03 us | fork/exec + PTY allocation |
| `list_jobs` (10k jobs, 50 rows) | 0.162-0.206 ms | 1.62-2.06 us | one indexed SQLite query + mutex |
| FTS search (10k documents) | 3.373-3.483 ms | 33.73-34.83 us | FTS tokenizer + query + mutex |
| job log tail (8 MB, 100 lines) | 0.052-0.057 ms | 0.52-0.57 us | 64 KiB window open/seek/read/close |
| same 8 MB, full read | 3.393-3.784 ms | 33.93-37.84 us | linear read of the whole file |
| Home Audit scan stage (synthetic /24, persisted events) | 2028-2553 ms | 20.28-25.53 ms | three concurrent 1.5 s discovery windows + probes |
| `crucible-helper self-check` (direct user run) | 2-10 ms (first 10, warm 2) | 0.02-0.10 ms | process spawn + exec |
| `sudo -n true` (timestamp expired) | 8 ms warm (33 ms first), status 1 | 0.08 ms | sudo/polkit path + process spawn |
| WiFi injection probe on MT7612U (unchanged) | 9.055 s | 90.55 ms | bounded 30-try probe runtime |
| WiFi capture (unchanged) | 10 s requested | 100 ms | deliberate bounded observation window |

The window target is below the cost of creating and painting a WebKit window
before the first Crucible frame. The paint target is roughly one hundredth of
the measured frame. The terminal target is 7.42-14.03 us, below one
`/usr/bin/true` spawn (1-2 ms); the DB list target (1.62-2.06 us) is below one
sysfs open/read/close (median 2.174 us, 2.029-18.911 us); the FTS target
(33.73-34.83 us) is below a simple indexed SQLite list query (162-206 us); the
log-tail target is below one open/seek/read/close sequence.

At 8 MB the fixed-window tail is 61.3-72.8x faster than reading the whole file
across paired runs (59.5-72.8x using run extremes: max full read / min tail =
72.8x, min full read / max tail = 59.5x), and the ratio grows with file size,
but that is an implementation comparison, not 100x faster than the current
tail itself. It still does not reach 100x at this size in this run.

The Home Audit scan contains three concurrent 1500 ms discovery windows
(mDNS, SSDP and ONVIF), already 59-74 times the 100x target before Nmap, HTTP,
TLS, RTSP or ONVIF probes. The real injection probe and a requested 10 s
capture have their own deliberate runtime; their 100x targets are below tool
startup and the observation-window semantics. The direct helper self-check
target of 0.02-0.10 ms is below a single `/usr/bin/true` spawn (1-2 ms) and
the helper self-check itself (2-10 ms); the sudo-invoked path is a privileged
boundary, not a latency budget.

### Doctor

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| `doctor.build_report` cold | 11.277-13.307 ms | 112.77-133.07 us | version probes for 6 installed tools (15 registry entries) + adapter/sysfs collection |
| `doctor.build_report` warm | 1.494-1.789 ms | 14.94-17.89 us | adapter/sysfs collection + version cache |
| `tools.detect_all` cold | 11.515-18.628 ms | 115.15-186.28 us | process spawn per installed tool |
| `tools.detect_all` warm | 0.093-0.109 ms | 0.93-1.09 us | in-memory cache lookup |
| `adapters.collect` | 1.399-1.511 ms | 13.99-15.11 us | directory + sysfs reads |
| `settings.get` median | 0.0001 ms | 1 ns | function call + mutex |
| one `/usr/bin/true` spawn | 1-2 ms | 10-20 us | kernel fork/exec |
| one `nmap --version` | 4 ms | 40 us | external binary startup |
| one sysfs open/read/close | median 2.174 us (2.029-18.911) | 0.0217 us | kernel + filesystem |
| one `ip -4 route show` query | 2-4 ms | 20-40 us | external binary startup |
| one `sudo -n true` | 8 ms warm (33 ms first), status 1 | 0.08 ms | sudo/polkit path + process spawn |
| `crucible-helper self-check` (direct user run) | 2-10 ms | 0.02-0.10 ms | process spawn + exec |

Cold Doctor cannot reach 112.77-133.07 us because one `/usr/bin/true` costs
1-2 ms (7-20 times the whole target), one `nmap --version` costs 4 ms and the
installed-tool probes themselves run in that cold path. Cold tool detection
cannot either, for the same spawn floor. Warm Doctor cannot reach
14.94-17.89 us because `adapters.collect` alone costs 1.399-1.511 ms and the
warm cache only removes the version probes, not adapter/sysfs collection.
`settings.get` is already a lock and clone; a 1 ns path is below the cost of
the mutex and function call. Audit scope also starts trusted `ip` processes;
one query is 2-4 ms, already above the Home Audit scan target before any
network probe.

Removing the external probes, adapter evidence or root helper boundary would
make the Doctor faster and useless. The fixed floor is the evidence itself.

### Tests

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| full `scripts/test.sh` gate (warm) | 15164-16168 ms | 151.64-161.68 ms | guards + lint + build + compile + Lean models |
| release build (`npx tauri build --no-bundle`) | 139838 ms | 1398.38 ms | rustc/link + WebKit release build |
| `guards.py` alone | 824-983 ms | 8.24-9.83 ms | Python startup + file scan + pack/Arsenal/MSF/lab/BLE/GeoMac guards |
| `npm run lint` | 1793-1872 ms | 17.93-18.72 ms | Node startup + ESLint |
| `npm run build` | 5340-6123 ms | 53.40-61.23 ms | Node startup + Vite/TypeScript |
| Rust test run | 6906-8069 ms | 69.06-80.69 ms | cargo + 376 Rust tests + Lean differentials |
| `scripts/models.sh` | 2040-2360 ms | 20.40-23.60 ms | Lean typecheck of both models |
| `cargo fmt --check` | 458-840 ms | 4.58-8.40 ms | rustfmt process |
| `cargo clippy -D warnings` | 185-227 ms | 1.85-2.27 ms | cargo + rustc |
| one `python3 -c pass` | 17-25 ms | 0.17-0.25 ms | Python startup |
| one `node -e 0` | 36-38 ms | 0.36-0.38 ms | Node startup |
| one `cargo --version` | 8-10 ms | 0.08-0.10 ms | cargo startup |

The gate now runs **595 tests** (376 Rust + 219 frontend; 12 Rust tests are
ignored manual benchmarks or environment-specific checks). At the 100x target
of 151.64-161.68 ms, each test would have 255-272 us including guard, lint,
build, compilation and both Lean models; the current run is about
25.5-27.2 ms per test. `cargo fmt --check` alone takes 458-840 ms, 2.8-5.5
times the entire gate target; `clippy` alone takes 185-227 ms (1.1-1.5x);
`guards.py` takes 824-983 ms (5.1-6.5x); `scripts/models.sh` takes
2.04-2.36 s (12.6-15.6x); `npm run lint` takes 1.79-1.87 s (11.1-12.3x);
`npm run build` takes 5.34-6.12 s (33.0-40.4x); the Rust test run takes
6.91-8.07 s (42.7-53.2x). Even making every test free would leave the gate
above its 100x target. The release build target of 1398 ms is about one
hundredth of the measured 139.8 s rustc/link/WebKit build.

### Why 100x faster is impossible, formally

Amdahl's law: if a fraction of a workload has a fixed cost `F`, the optimized
time cannot be below `F`. If the current time is `T`, 100x faster requires
`T/100 >= F`, or `F <= T/100`. In the tables above the fixed floor is already
above `T/100` on the dominant paths of all three layers:

- **Product:** WebKit window creation and paint (1.42-1.74 ms / 12.18-12.57 ms
  targets vs 142-174 ms / 1218-1257 ms migration actual; warm 1.55-1.65 ms /
  12.36-12.85 ms targets vs 155-165 ms / 1236-1285 ms), fork/exec + PTY
  (7.42-14.03 us target vs 0.742-1.403 ms), the SQLite/FTS prepare/step and
  mutexes (1.62-2.06 us and 33.73-34.83 us targets vs 0.162-0.206 ms and
  3.373-3.483 ms), the log-tail syscall (0.52-0.57 us target), the Home
  Audit's three 1.5 s discovery windows (20.28-25.53 ms target), the helper
  process boundary (0.02-0.10 ms target vs 2-10 ms direct, 8 ms sudo warm),
  the real injection probe (9.055 s vs 90.55 ms target) and the 10 s capture
  window (vs 100 ms target).
- **Doctor:** external `--version` processes for installed tools, adapter
  sysfs reads (1.399-1.511 ms), the mutex/function-call floor of settings,
  trusted `ip` queries for audit scope, and sudo/helper startup.
- **Tests:** rustfmt, clippy, Python startup, Node startup, cargo, the compiler,
  release linking and two Lean model typechecks. These run once per gate
  regardless of test count.

Only paths whose fixed floor is negligible can beat 100x. The only such
observed comparison remains the fixed-window log tail relative to a full-file
read (61.3-72.8x across paired runs at 8 MB, growing with file size), which is
an alternative implementation, not 100x faster than the current tail. The
release build target is 1398 ms while the actual toolchain/link step is 139.8 s,
and the gate target is smaller than `cargo fmt --check` alone. A micro
operation could be rewritten in theory, but the product, Doctor and gate are
dominated by floors outside the rewritten code.

### Why "100x safer" is not a statement

Security is a partial order over threats and properties, not a ratio scale. The
trusted computing base now includes Linux, 296 normal Rust packages (462
packages in `Cargo.lock` including build and dev dependencies), 144 dynamic
system libraries for the app (5 for the helper) including WebKitGTK,
JavaScriptCoreGTK, GTK, GLib, libsoup, libc, Wayland/X11, SQLite, Rust std, the
root-owned `crucible-helper` binary, Linux network namespaces,
cfg80211/mac80211 and the MT7612U driver/firmware, NetworkManager,
sudo/pkexec, external tools including Nmap, `ip`, `iw`, `rfkill`, `nmcli`,
`ethtool`, `openssl`, `airodump-ng`, `aireplay-ng`, `aircrack-ng` and
`curl` 8.23.0, and rootless Podman 6.2.1 with its container stack (netavark,
conmon, crun, pasta, rootlessport, nftables) plus the pinned lab images pulled
for the Sprint 10 proof (`python:3.12-alpine`, `gcc:14-bookworm`,
`php:8.4.26-apache`, `vulhub/bash:4.3.0-with-httpd`). BlueZ 5.88 / bluetoothd
and the system D-Bus are now in the BLE runtime path; the BLE model metadata
and keys come from the bundled KU Leuven WhisperPair artifact (CC BY 4.0) and
the GeoMac outline from bundled Natural Earth data. Hydra, Cameradar,
`msfconsole` and `msfvenom` are registered optional tools and are absent on the
reference host. None of these third-party components is verified by this
repository. The app's own code is now about 48.7k Rust lines and 27.5k
TypeScript/TSX frontend lines (34.4k including CSS) inside that base; Sprint 11
added 9,104 Rust lines and 5,204 frontend lines in the diff from `0b4c347`
(including tests and CSS) and 2 bundled BLE content files (3,183 lines: 25
keyed models and a 2,878-row catalog). Sprint 11 adds `bluer`/D-Bus/BlueZ LE
scanning and GATT, P-256 ECDH and AES KBP cryptography, a loopback Fast Pair
simulator, account-key write path gated by scope, `curl` HTTPS WLoc lookup and
an offline map/import/export surface. Those are new trusted-runtime and data
surfaces; they are not a monotone safety improvement. No new Cargo dependency
was avoided by hiding it in code: the package counts rose from 253 normal / 416
lock to 296 normal / 462 lock.

A 100x risk reduction would require a complete threat model and a verified
trusted computing base, and it would still fail against an adversary who
chooses a new strategy. A change that removes one class of root-code or
network-abuse risk can be worth everything in one threat model and nothing in
another; counting findings can be gamed by renaming them. The app intentionally
executes network tools, moves radios, talks to LAN devices, runs disposable
containers and now sends an explicit WLoc request to Apple; removing that
capability would make it safer and useless.

What is provable is categorical: no generic root runner, no shell, strict CSP,
argv-only execution, no `unsafe`, private 0600/0700 settings/logs/journal/
captures, bounded output/requests/timeouts/captures, helper UID drop and
capability bounding, wiphy-only namespace move, target-only rfkill, regulatory
watchdog/restore, no global `pkill`/`airmon-ng check kill`, shared-adapter
explicit opt-in and transient monitor cleanup, capability matrix hiding
unproven actions, Destructive gate for deauth/WPS, bounded targeted deauth
with broadcast off by default, WPS/PIN redaction, masked adapter MACs in UI,
URL userinfo rejection, process-tree termination, one Safety Mode boundary,
audit level ceiling, destructive home-audit content refused, per-device
intrusive opt-in gated in Rust and Lean, one scope guard that rejects
public/CGNAT/link-local/VPN/loopback/wide targets, gateway containment,
one-attestation scope declaration, off-link ONVIF/UPnP target rejection, XML
entity/XXE rejection, no redirects or body storage in CVE checks,
in-scope-only probes, link-loss cancellation with no auto-resume, search that
never indexes MAC/OUI/serial, share-report redaction at build time, and
migrations that preserve v3/v4/v5/v6/v7/v8 rows. Sprint 08 adds: Arsenal
variables are typed and substituted into one argv element, a template run
requires explicit confirmation and a live Safety Mode check, Hydra/Cameradar
jobs must match Crucible's exact argv shape in `run_job`, RTSP userinfo is
stripped, and the project report removes handshake passphrases/SSIDs/BSSIDs and
secret argv values when redacted while files use `create_new` 0600. Sprint 09
adds: Metasploit content is schema-validated and embedding-guarded; `msf.rs`
has no Safety Mode gate and carries an explicit no-filter/never-run user module
warning; raw console uses the resolved binary with fixed empty argv and a
scrubbed environment; module/session calls use fixed `-q -x` strings and
bounded output; user module archives reject traversal, symlinks and
oversize/duplicate/non-`.rb` entries and install private 0600 files without
running them; msfvenom exact argv and payload/format/host/port allowlists are
validated in `run_job` and output is restricted to the private `payloads`
directory; lab sessions refuse public IPs, host interfaces and mismatched
ports before storing a row, reset clears target state only, replay keeps the
earlier transcript/code and gets a new run id; schema v7 migrates v6 without
losing rows; terminal output is buffered replay-once so fast sessions do not
lose data. Sprint 10 adds: lab content is schema-validated and
embedding-guarded; lab networks are `--internal --disable-dns` with
loopback-only published ports; targets run with `--cap-drop ALL`,
`no-new-privileges`, equal memory/swap, CPU/PID/nofile/tmpfs/runtime limits,
no host mounts/devices, a container-netns low-port sysctl and an inspect guard;
rootless-netns nft rules drop link-local egress and any discovered gateway; the
target guard rejects public IPs, host interfaces/IPs, the default gateway,
loopback and out-of-subnet targets; images are digest-pinned and
`--pull=never`, with explicit confirmed digest approval for pulls; local builds
run in a private 0600 scratch context with `--no-cache --pull=never`; exploit
scripts carry an env token/CIDR guard and run only in an ephemeral attacker
container on the lab network; reset removes containers/network/volumes/ports/
nft and replay preserves the old record/transcript with a new run id; orphan
cleanup is label-scoped; Safety Mode has no gate in `lab.rs`/`lab_content.rs`;
lab content guard rejects CC BY-NC-SA and missing warnings/tests/pins; the
embedded target shell is fixed-argv `podman exec -it` with a bounded
transcript. Sprint 11 adds: BLE scans only on an explicit action, Fast Pair is
the default filter and all-BLE requires privacy acknowledgement, advertisement
history dedupes by payload hash/4 dBm bucket with 24 h retention and purge,
addresses are masked in UI/evidence/exports, malformed Fast Pair payloads are
data not panics, the model database is embedded/licence-checked/on-curve and
missing keys fail closed before connect, write-ACK-only and pairing-mode
advertisements are never Vulnerable, KBP requests are verified for address/salt
and responses decrypted/validated by type/address, `guarded_write` with
`LabScope` is the single write gateway (verify scope forbids passkey/account
key/Pair), the lab chain requires Destructive and one named 10-minute lab
target cleared/cancelled on Safety Mode drop, no flood API exists, one
account-key write is allowed, account/session keys are zeroized and never
stored/logged/exported, simulator modes are loopback-only and discard validated
keys, GeoMac pins/imports validate every row before insert with dedupe/caps,
WLoc uses fixed-argv HTTPS curl with a private 0600 request file and explicit
single-BSSID action (no pin on miss), exports escape XML/CSV and guard formula
prefixes, mask BSSIDs by default with explicit opt-in, and write private 0600
`create_new` files without upload; schema v9 migrates v8 without losing rows.
Those are invariants with tests, not a multiplier.

### Why zero bugs, zero errors and zero warnings cannot be proven

Rice's theorem: every non-trivial semantic property of partial computable
functions is undecidable. "This program is correct for all inputs" is
non-trivial; program equivalence is undecidable. A finite suite samples inputs.
The compiler, kernel, WebKit, hardware, firmware, BlueZ, curl, container
runtime and external tools are additional assumptions. "Zero errors" for all
runtime inputs and "zero warnings" for all future compilers and linters cannot
be proven either; even compiler diagnostics are finite checks against one
toolchain and one set of flags.

At this commit the gate has **zero known failing checks and zero known
compiler/lint warnings**: `scripts/test.sh` is green (three consecutive runs),
release build has no warnings, clippy runs with `-D warnings`, ESLint with
`--max-warnings 0`, `cargo fmt --check` passes, and `scripts/models.sh`
typechecks both Lean models. That is a statement about the checks that ran, not
a universal zero.

This is empirical, not only theoretical. Before Sprint 07, four bugs escaped
green gates: the M2A raw-stdout Nuclei bug, ten M2B audit findings (one medium
and nine low), the M2.5 stale `included` bug, and the Sprint 06 schema-v3
migration crash (`CREATE INDEX jobs_audit_idx` before `audit_id`). Sprint 07
added five defects that the unit suite alone did not catch until real
hardware/app/lab testing; all were fixed and locked before the final gate and
CI. Sprint 08 added two defects caught during development and before the final
gate: template and target validation trimmed trailing control characters
(`PORT="80\n"` was accepted until the variable validation test;
`127.0.0.1\n` was accepted by Hydra/Cameradar target validation), and the Hydra
IPv6 plan produced `ssh://[::1]:22` that its own `validate_job_args` rejected.
Both were fixed and locked with
`variable_values_are_validated_and_never_split_arguments`,
`plan_validates_the_target_and_builds_exact_args`, and the IPv6 assertion in
`plan_validates_single_credentials_and_service_url`. Sprint 09 added four
defects caught during development and the real-app proof before the final gate
and CI: the lazy Metasploit page lacked xterm/terminal CSS so the PTY rendered
blank; terminal output emitted before a React view subscribed was lost (fixed
with replay-once terminal buffering and `terminal-buffer.test.ts`); an instant
msfvenom job exited before `activePayloadRef` was set and left the payload
`running` (fixed by rechecking `listJobs` after setting the ref and re-verified
in the real app); and replay left the earlier session selected while the Lab
page still said there was no MSF lab profile/session store (fixed by selecting
the new replay session and correcting the copy). Sprint 10 added five defects
caught during development, the live Podman proofs and the real-app proof before
the final gate and CI: the local build cache reused the vulnerable
`ENV VARIANT` layer for the patched image without `--no-cache`; `php:8.4.26-apache`
could not bind port 80 under `--cap-drop ALL` (fixed with the container-netns
`net.ipv4.ip_unprivileged_port_start=0` sysctl and guard); rootless internal
networks with `--disable-dns` assign `10.42.<n>.1` to the first container and
have no gateway (fixed target guard and gateway-aware nft rules); switching
labs kept another lab's active session in the workbench (fixed with a page
filter and test); and subnet conflict retry only matched "already
exists/overlap/conflict", missing Podman's "already used" message (fixed with
`network_conflict_message` and a test). Sprint 11 added seven defects caught
during development, the real-app proof and proof review before the final gate
and CI: the basic KBP response salt width was initially treated as 7 bytes
instead of 9 (fixed and locked by the basic/extended round-trip test); WLoc
MAC normalization reused a colon-only parser and rejected hyphenated BSSIDs
(fixed with separator-tolerant 12-hex normalization); imported GeoMac pins
without a source were tagged `import` instead of deriving lookup/scan/cracked
from the category (fixed by `normalize_source(None, category)`); BLE name
sanitisation left a trailing space after removing a control character (fixed
by trimming after filtering); the main frontend chunk crossed Vite's 500 kB
warning after adding BLE/GeoMac wiring (fixed by lazy-loading ToolboxPage,
SettingsPage, CvePage and HomeAuditPage, main 469.95 kB); the BLE verification
history table allowed long reasons to overlap the Action column and push
"View evidence" off-screen (fixed with fixed table layout and a higher
specificity wrapping rule, re-verified in the final screenshot); and the first
simulator screenshot included the host adapter's real Bluetooth address
(redacted before commit). All were fixed before the final gate; tests, guards
and the proof lock them.

The 376 Rust and 219 frontend tests establish zero known failing checks at
this commit, not zero bugs for all inputs. A green gate is evidence, not a
proof.

### What can be guaranteed

- Budgets: Doctor cold <= 50 ms (measured 11.277-13.307 ms) and warm <= 5 ms
  (1.494-1.789 ms); terminal open <= 2 ms (0.742-1.403 ms); DB list <= 5 ms
  (0.162-0.206 ms); FTS <= 50 ms (3.373-3.483 ms); log tail <= 1 ms
  (0.052-0.057 ms); the direct WiFi helper self-check is a privileged
  boundary, not a latency budget.
- Startup in headless Sway software rendering: warm schema v9 155-165 ms
  window and 1236-1285 ms paint; the v4-to-v9 migration set measured 174 ms
  window and 1257 ms paint on its first run, then 142-152 ms window and
  1218-1229 ms paint (overall 142-174 ms window, 1218-1257 ms paint). The
  earlier Hyprland run measured 155-192 ms window and 618-682 ms paint; the
  first-content budget is a target for the reference Hyprland host, not
  headless software rendering.
- Home Audit synthetic `/24` scan stage: 2.028-2.553 s from the three
  completed persisted Safe/Intrusive/retest runs, well under the 10-minute
  budget; link-loss abort in 2.754 s with partial evidence kept. The audit
  code is unchanged from Sprint 06; no live audit was rerun in this proof.
- WiFi real proof: isolated MT7612U session with `wlo1` route/gateway intact;
  monitor channel 6; injection probe passed in 9.055 s; 10 s capture stored
  private 0600 PCAP/CSV; MAC change/restore; clean stop restored
  NetworkManager, managed type and `wlo1`; kill -9 + relaunch recovered
  namespace/journal automatically; hwsim lab handshake verified and cracked
  to `cruciblelabpass` (`docs/proof/sprint-07-wifi.md`). Not rerun here.
- M4A, Sprint 09 and Sprint 10 real app proofs remain in
  `docs/proof/sprint-08-m4a.md`, `docs/proof/sprint-09-msf.md` and
  `docs/proof/sprint-10-lab.md`; not rerun here.
- Sprint 11 real app proof (`docs/proof/sprint-11-ble-geomac.md`): headless
  Sway release binary, schema v9; real BlueZ 5.88/hci0 Fast Pair and all-BLE
  scan (13 nearby devices, 16 deduplicated advertisement rows) followed by
  history purge; loopback simulator passive evidence, active KBP probe
  (Vulnerable), lab chain (Completed with bond/passkey/one account-key write,
  `accountKeyPersisted: false`, `noKeyMaterialRecorded: true`), GATT tree and
  Safe/Intrusive/Destructive gating; GeoMac offline map pin, detail, real
  `curl` Apple WLoc request for a synthetic BSSID (no location, no pin), and
  KML export (0600 file, masked BSSID, coordinates and SHA-256 preview).
  Screenshots `docs/screenshots/m5-ble-safe-simulator.png`,
  `m5-ble-gatt.png`, `m5-ble-lab-target.png`, `m5-ble-evidence.png`,
  `m5-geomac-map.png` and `m5-geomac-wloc-export.png`; model lookup
  `0xF00000` fails closed with no public key.
- Categorical security invariants listed above, with tests for template
  validation/confirmation/mode gates, exact Hydra/Cameradar/msfvenom argv,
  RTSP userinfo stripping, report redaction and private exclusive files,
  Metasploit content/wiring guards, private module/payload install, lab target
  guard/reset/replay, terminal event buffering, Sprint 10 lab
  content/wiring/isolation/limits/licence guards and live Podman proofs, and
  Sprint 11 BLE content/wiring guards (single write gateway, no flooding,
  Safety Mode gates, simulator modes, no persistence), BLE parser/crypto/
  simulator/scope tests, GeoMac WLoc/import/export/redaction/private-file
  tests and `check_geomac_wiring`.
- Quality evidence: 376 Rust + 219 frontend tests (595 total; 12 Rust
  ignored), Lean Safety mode, audit model (780-line differential) and WiFi
  model (336-line differential), twelve CVE entries, two Arsenal templates,
  four curated MSF presets plus two guided exercises, eleven lab content
  entries (84 files, 2,790 lines), two BLE content files (3,183 lines: 25
  keyed models and 2,878 catalog rows), thirteen variants x three fixtures,
  real Home Audit `/24` runs in `plan/sprint-05.md` and `plan/sprint-06.md`,
  real WiFi proof in `docs/proof/sprint-07-wifi.md`, M4A proof in
  `docs/proof/sprint-08-m4a.md`, Sprint 09 proof in
  `docs/proof/sprint-09-msf.md`, Sprint 10 proof in
  `docs/proof/sprint-10-lab.md`, Sprint 11 proof in
  `docs/proof/sprint-11-ble-geomac.md`, screenshots
  `docs/screenshots/m4a-arsenal.png`, `m4a-hydra.png`, `m4a-cameradar.png`,
  `m4a-reports.png`, `m4-msf-normal.png`, `m4-msf-modules.png`,
  `m4-msf-lab.png`, `m4b-lab-catalog.png`, `m4b-lab-image-review.png`,
  `m4b-lab-workbench.png`, `m4b-lab-replay.png`, `m4b-lab-shell.png`,
  `m5-ble-safe-simulator.png`, `m5-ble-gatt.png`, `m5-ble-lab-target.png`,
  `m5-ble-evidence.png`, `m5-geomac-map.png`, `m5-geomac-wloc-export.png`,
  CI green, zero known gate warnings.
- Residual risk: Linux/WebKit/SQLite/NetworkManager/cfg80211/USB WiFi
  firmware/BlueZ 5.88/curl/external tools/root helper; rootless
  Podman/netavark/conmon/crun/pasta/rootlessport/nft and the pulled container
  images expand the TCB; local lab build recipes can invoke package
  managers/network fetches; the BLE model data, crypto crates and bundled map
  geometry expand the data/dependency base; Hydra, Cameradar, `msfconsole` and
  `msfvenom` absent on the reference host; real BlueZ pairing agent/HFP
  capture/privacy levels A/B/C are not implemented and the lab chain is
  simulator-proven only; no physical vulnerable/patched Fast Pair accessory was
  tested; Apple WLoc is undocumented and the live proof returned no location
  (fixture-proven); Tier 1 CVE images beyond PHP2Shell start/cgroup containment
  and Shellshock digest pull were not exercised live, and
  Spring4Shell/React2Shell/Shellshock carry explicit `patchedRecipe` notes
  instead of a published pinned patched image; raw msfconsole is unfiltered;
  full mutation report not completed (Tauri rebuild cost), Lean not installed
  in CI, real RF deauth/WPS and physical shared-adapter mode not rerun, full
  IEEE OUI database and token-bucket timing still pending. The Home Audit
  timing is from persisted synthetic events because the audit code is
  unchanged.

### Reproduce

```sh
scripts/bench.sh
scripts/bench-sprint2.sh
scripts/test.sh
npm run lint
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --all-features -- -D warnings
python3 scripts/guards.py
scripts/models.sh
npx tauri build --no-bundle
cargo test --manifest-path src-tauri/Cargo.toml --lib ble
cargo test --manifest-path src-tauri/Cargo.toml --lib geomac
```

The benchmark scripts were run three times each sequentially (Doctor and
product tables); the floor commands were run three times each. Startup was
measured with `/tmp/proof-startup-s8.sh` on a headless Sway output. The
migration set copied `/tmp/s6-proof/state/data` (schema v4) to
`/tmp/opencode/proof-s11/state-migrate`; the first run migrated it to v9
(174 ms window, 1257 ms paint) and the next two measured 142 ms/1229 ms and
152 ms/1218 ms. The warm set `/tmp/opencode/proof-s11/state-warm` was copied
from `/tmp/crucible-ui-warm-s10` (schema v8), migrated once unmeasured to v9,
then measured at 155-165 ms window and 1236-1285 ms paint. Rebuild the release
with `npx tauri build --no-bundle` after the release benchmark scripts and
before measuring startup, because `cargo test --release` overwrites
`target/release/crucible` with a build that points at `devUrl`. The Home Audit
timing comes from the persisted events of the synthetic `10.60.0.0/24` runs in
`/tmp/s6-proof`; its fixtures are in `scripts/audit_fixture.py`. WiFi timings
and behavior come from `docs/proof/sprint-07-wifi.md`; Sprint 10 live proofs
and real-app details are in `docs/proof/sprint-10-lab.md`; Sprint 11 live
proofs, screenshots and defects are in `docs/proof/sprint-11-ble-geomac.md`.

## Proof run: product, Doctor and tests, after Sprint 12 (scoped BlueZ pairing agent, HFP AG diagnostics/capture and BLE privacy A/B/C)

Date: 2026-12-17. Code at `ae562d9` (Sprint 12 feature/proof code
`450566f`, CI record `ae562d9`); this proof document follows that code. The
measurements were taken on the working tree with the same source after the
Sprint 12 gate and both CI runs were green: feature run 49933984301 green in
5m4s on `450566f`, and CI record run 49934898348 green in 4m35s on `ae562d9`.
CI run 49939144707 is green in 3m54s on proof commit `eebd242`. This section
supersedes the post-Sprint-11 numbers above.

Environment: the same Arch/Omarchy reference host with rootless Podman 6.2.1,
BlueZ 5.88 (`hci0`), PipeWire 1.6.12, WirePlumber, `pactl`
(17.0-134-g77d25), `pw-record` and curl 8.23.0 installed; no lab images were
pulled during Sprint 12 and no physical HFP headset or Fast Pair accessory
was attached. Startup used the release binary built with
`npx tauri build --no-bundle` (166,305 ms, zero warning/error lines,
13,325,032 bytes, SHA-256
`0b6f7ad66377b80e4cefd18b0b07bc9a98afda3649c24b1b82424b8c1ad6c8ac`) in a
headless Sway output at 1920x1080 with software rendering. Window mapping was
polled with `swaymsg`; the first painted frame used `grim` and `identify`.
Benchmarks are warm release-mode tests; ranges are three runs unless stated.
The release helper was 2,977,768 bytes at
`src-tauri/target/release/crucible-helper`, SHA-256
`b68dbd5b803a8452992a3e82aec39952357009f04c85f8430159d1ec60d10273`; the
installed root helper at `/usr/lib/crucible/crucible-helper` remained the
manually installed older Sprint 07 binary (2,977,256 bytes). During this rerun
the `sudo` timestamp was expired: `sudo -n true` failed closed (status 1,
password required) in 9 ms warm (30 ms on the first cold run), and the helper
self-check was measured directly as the user with the JSON request on stdin
(0.88-1.07 ms, status 0) instead of through sudo.

Startup used two data sets under `/tmp/opencode/proof-s12`. The migration set
copied the Sprint 06 schema-v4 `/tmp/s6-proof/state/data` into
`state-migrate`; its first run migrated it to schema v10 (180 ms window,
1311 ms paint) and the next two measured 157 ms/1307 ms and 157 ms/1297 ms
(overall 157-180 ms window, 1297-1311 ms paint). The warm set `state-warm`
copied `/tmp/opencode/proof-s11/state-warm` (schema v9); one unmeasured run
migrated that database to v10, then a first measured pass under host load
showed paint outliers (1332-2361 ms) and was repeated after warmup; the final
three measured runs were warm schema-v10 runs (134-151 ms window, 1240-1280
ms paint). The Home Audit timing is from the persisted synthetic
`10.60.0.0/24` events in `/tmp/s6-proof` because the audit code did not change
in Sprint 07 through 12: the three completed scans have `scan_started` to
`scan_completed` durations 2547 ms, 2553 ms and 2028 ms (range 2.028-2.553
s), and the link-loss audit has `scan_started` to `link_lost` 2754 ms. WiFi
injection and capture values are unchanged from the Sprint 07 real MT7612U
proof in `docs/proof/sprint-07-wifi.md`. The release build must be rebuilt
with `npx tauri build --no-bundle` after the `cargo test --release` benchmarks
and before the startup measurement: `cargo test --release` overwrites
`target/release/crucible` with a build that points at `devUrl`
(`localhost:1420`) instead of the bundled frontend.

### Product

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| first window mapped | 157-180 ms migration (v4-to-v10 first 180), warm v10 134-151 ms | 1.57-1.80 ms / 1.34-1.51 ms | WebKit/GTK window creation; migration set includes v4 to v10 |
| first painted frame | 1297-1311 ms migration (first 1311), warm v10 1240-1280 ms | 12.97-13.11 ms / 12.40-12.80 ms | WebKit layout, paint and compositing |
| terminal open + close | 0.705-0.869 ms (runs 0.869, 0.705, 0.752) | 7.05-8.69 us | fork/exec + PTY allocation |
| `list_jobs` (10k jobs, 50 rows) | 0.153-0.165 ms | 1.53-1.65 us | one indexed SQLite query + mutex |
| FTS search (10k documents) | 3.001-3.445 ms | 30.01-34.45 us | FTS tokenizer + query + mutex |
| job log tail (8 MB, 100 lines) | 0.048-0.094 ms (run 3 outlier 0.094; runs 1-2 0.056, 0.048) | 0.48-0.94 us | 64 KiB window open/seek/read/close |
| same 8 MB, full read | 3.435-4.717 ms | 34.35-47.17 us | linear read of the whole file |
| Home Audit scan stage (synthetic /24, persisted events) | 2028-2553 ms | 20.28-25.53 ms | three concurrent 1.5 s discovery windows + probes |
| `crucible-helper self-check` (direct user run) | 0.88-1.07 ms (status 0) | 8.8-10.7 us | process spawn + exec |
| `sudo -n true` (timestamp expired) | 9 ms warm (30 ms first), status 1 | 0.09 ms | sudo/polkit path + process spawn |
| WiFi injection probe on MT7612U (unchanged) | 9.055 s | 90.55 ms | bounded 30-try probe runtime |
| WiFi capture (unchanged) | 10 s requested | 100 ms | deliberate bounded observation window |

The window target is below the cost of creating and painting a WebKit window
before the first Crucible frame. The paint target is roughly one hundredth of
the measured frame. The terminal target is 7.05-8.69 us, below one
`/usr/bin/true` spawn (1-3 ms); the DB list target (1.53-1.65 us) is below one
sysfs open/read/close (median 10.579 us, 10.117-33.975 us); the FTS target
(30.01-34.45 us) is below a simple indexed SQLite list query (153-165 us); the
log-tail target (0.48-0.94 us) is below one open/seek/read/close sequence.

At 8 MB the fixed-window tail is 50.2-71.6x faster than reading the whole
file across paired runs (71.4x, 71.6x, 50.2x); using run extremes the ratio is
36.5-98.3x (max full read / min tail = 4.717/0.048 = 98.3x; min full read /
max tail = 3.435/0.094 = 36.5x). Even the extreme outlier ratio stays below
100x, and the paired runs are 50-72x; the ratio grows with file size, but that
is an implementation comparison, not 100x faster than the current tail itself.

The Home Audit scan contains three concurrent 1500 ms discovery windows
(mDNS, SSDP and ONVIF), already 59-74 times the 100x target before Nmap, HTTP,
TLS, RTSP or ONVIF probes. The real injection probe and a requested 10 s
capture have their own deliberate runtime; their 100x targets are below tool
startup and the observation-window semantics. The direct helper self-check
target of 8.8-10.7 us is below a single `/usr/bin/true` spawn (1-3 ms) and the
helper self-check itself (0.88-1.07 ms); the sudo-invoked path is a privileged
boundary, not a latency budget.

### Doctor

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| `doctor.build_report` cold | 9.695-15.668 ms | 96.95-156.68 us | version probes for 6 installed tools (15 registry entries) + adapter/sysfs collection |
| `doctor.build_report` warm | 1.285-1.361 ms | 12.85-13.61 us | adapter/sysfs collection + version cache |
| `tools.detect_all` cold | 10.221-15.766 ms | 102.21-157.66 us | process spawn per installed tool |
| `tools.detect_all` warm | 0.080-0.116 ms | 0.80-1.16 us | in-memory cache lookup |
| `adapters.collect` | 1.240-1.382 ms | 12.40-13.82 us | directory + sysfs reads |
| `settings.get` median | 0.0000-0.0001 ms | 0-1 ns | function call + mutex |
| one `/usr/bin/true` spawn | 1-3 ms | 10-30 us | kernel fork/exec |
| one `nmap --version` | 4-8 ms | 40-80 us | external binary startup |
| one sysfs open/read/close | median 10.579 us (10.117-33.975) | 0.1058 us | kernel + filesystem |
| one `ip -4 route show` query | 2-7 ms | 20-70 us | external binary startup |
| one `sudo -n true` | 9 ms warm (30 ms first), status 1 | 0.09 ms | sudo/polkit path + process spawn |
| `crucible-helper self-check` (direct user run) | 0.88-1.07 ms | 8.8-10.7 us | process spawn + exec |

Cold Doctor cannot reach 96.95-156.68 us because one `/usr/bin/true` costs
1-3 ms (6-31 times the whole target), one `nmap --version` costs 4-8 ms and the
installed-tool probes themselves run in that cold path. Cold tool detection
cannot either, for the same spawn floor. Warm Doctor cannot reach
12.85-13.61 us because `adapters.collect` alone costs 1.240-1.382 ms and the
warm cache only removes the version probes, not adapter/sysfs collection.
`settings.get` is already a lock and clone; a 0-1 ns path is below the cost of
the mutex and function call. Audit scope also starts trusted `ip` processes;
one query is 2-7 ms, already above the Home Audit scan target before any
network probe.

Removing the external probes, adapter evidence or root helper boundary would
make the Doctor faster and useless. The fixed floor is the evidence itself.

### Tests

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| full `scripts/test.sh` gate (warm) | 14603-20381 ms | 146.03-203.81 ms | guards + lint + build + compile + Lean models |
| release build (`npx tauri build --no-bundle`) | 166305 ms | 1663.05 ms | rustc/link + WebKit release build |
| `guards.py` alone | 845-1239 ms | 8.45-12.39 ms | Python startup + file scan + pack/Arsenal/MSF/lab/BLE/HFP/GeoMac guards |
| `npm run lint` | 2450-3063 ms | 24.50-30.63 ms | Node startup + ESLint |
| `npm run build` | 6236-8355 ms | 62.36-83.55 ms | Node startup + Vite/TypeScript |
| Rust test run | 8268-12804 ms | 82.68-128.04 ms | cargo + 391 Rust tests + Lean differentials |
| `scripts/models.sh` | 2273-4113 ms | 22.73-41.13 ms | Lean typecheck of both models |
| `cargo fmt --check` | 515-641 ms | 5.15-6.41 ms | rustfmt process |
| `cargo clippy -D warnings` | 188-262 ms | 1.88-2.62 ms | cargo + rustc |
| one `python3 -c pass` | 18-22 ms | 0.18-0.22 ms | Python startup |
| one `node -e 0` | 29-46 ms | 0.29-0.46 ms | Node startup |
| one `cargo --version` | 7-9 ms | 0.07-0.09 ms | cargo startup |

The gate now runs **617 passing tests** (391 Rust passed + 226 frontend;
12 Rust tests are ignored manual benchmarks or environment-specific checks).
At the 100x target of 146.03-203.81 ms, each test would have 236.7-330.3 us
including guard, lint, build, compilation and both Lean models; the current
run is about 23.7-33.0 ms per test. `cargo fmt --check` alone takes 515-641 ms,
2.5-4.4 times the entire gate target; `clippy` alone takes 188-262 ms
(0.92-1.79x); `guards.py` takes 845-1239 ms (4.1-8.5x); `scripts/models.sh`
takes 2.27-4.11 s (11.2-28.2x); `npm run lint` takes 2.45-3.06 s
(12.0-21.0x); `npm run build` takes 6.24-8.36 s (30.6-57.2x); the Rust test
run takes 8.27-12.80 s (40.6-87.7x). Even making every test free would leave
the gate above its 100x target. The release build target of 1663 ms is about
one hundredth of the measured 166.3 s rustc/link/WebKit build.

### Why 100x faster is impossible, formally

Amdahl's law: if a fraction of a workload has a fixed cost `F`, the optimized
time cannot be below `F`. If the current time is `T`, 100x faster requires
`T/100 >= F`, or `F <= T/100`. In the tables above the fixed floor is already
above `T/100` on the dominant paths of all three layers:

- **Product:** WebKit window creation and paint (1.57-1.80 ms / 12.97-13.11 ms
  targets vs 157-180 ms / 1297-1311 ms migration actual; warm 1.34-1.51 ms /
  12.40-12.80 ms targets vs 134-151 ms / 1240-1280 ms), fork/exec + PTY
  (7.05-8.69 us target vs 0.705-0.869 ms), the SQLite/FTS prepare/step and
  mutexes (1.53-1.65 us and 30.01-34.45 us targets vs 0.153-0.165 ms and
  3.001-3.445 ms), the log-tail syscall (0.48-0.94 us target), the Home
  Audit's three 1.5 s discovery windows (20.28-25.53 ms target), the helper
  process boundary (8.8-10.7 us target vs 0.88-1.07 ms direct, 9 ms sudo
  warm), the real injection probe (9.055 s vs 90.55 ms target) and the 10 s
  capture window (vs 100 ms target).
- **Doctor:** external `--version` processes for installed tools, adapter
  sysfs reads (1.240-1.382 ms), the mutex/function-call floor of settings,
  trusted `ip` queries for audit scope, and sudo/helper startup.
- **Tests:** rustfmt, clippy, Python startup, Node startup, cargo, the compiler,
  release linking and two Lean model typechecks. These run once per gate
  regardless of test count.

Only paths whose fixed floor is negligible can beat 100x. The only such
observed comparison remains the fixed-window log tail relative to a full-file
read (50.2-71.6x across paired runs at 8 MB, 36.5-98.3x using run extremes,
growing with file size), which is an alternative implementation, not 100x
faster than the current tail. The release build target is 1663 ms while the
actual toolchain/link step is 166.3 s, and the gate target is smaller than
`cargo fmt --check` alone. A micro operation could be rewritten in theory, but
the product, Doctor and gate are dominated by floors outside the rewritten
code.

### Why "100x safer" is not a statement

Security is a partial order over threats and properties, not a ratio scale. The
trusted computing base now includes Linux, 296 normal Rust packages (462
packages in `Cargo.lock` including build and dev dependencies), 144 dynamic
system libraries for the app (5 for the helper) including WebKitGTK,
JavaScriptCoreGTK, GTK, GLib, libsoup, libc, Wayland/X11, SQLite, Rust std, the
root-owned `crucible-helper` binary, Linux network namespaces,
cfg80211/mac80211 and the MT7612U driver/firmware, NetworkManager,
sudo/pkexec, external tools including Nmap, `ip`, `iw`, `rfkill`, `nmcli`,
`ethtool`, `openssl`, `airodump-ng`, `aireplay-ng`, `aircrack-ng` and
`curl` 8.23.0, `pactl` 17.0-134-g77d25 / `pw-record` / PipeWire 1.6.12 /
WirePlumber (new HFP runtime path), and rootless Podman 6.2.1 with its
container stack (netavark, conmon, crun, pasta, rootlessport, nftables) plus
the pinned lab images pulled for the Sprint 10 proof (`python:3.12-alpine`,
`gcc:14-bookworm`, `php:8.4.26-apache`, `vulhub/bash:4.3.0-with-httpd`).
BlueZ 5.88 / bluetoothd / D-Bus and `bluer` were already in the BLE runtime
path; Sprint 12 adds the scoped `org.bluez.Agent1` pairing path and HFP
PipeWire/BlueZ audio capture to that base. The BLE model metadata and keys
come from the bundled KU Leuven WhisperPair artifact (CC BY 4.0) and the
GeoMac outline from bundled Natural Earth data. Hydra, Cameradar,
`msfconsole` and `msfvenom` are registered optional tools and are absent on
the reference host. None of these third-party components is verified by this
repository. The app's own code is now **52,017 Rust lines** and **28,695
TypeScript/TSX frontend lines (35,671 including CSS)** inside that base;
Sprint 12 added 3,296 Rust lines and 1,314 frontend lines in the diff from
`b6996e5` (including tests and CSS) and kept 2 bundled BLE content files
(3,183 lines: 25 keyed models and a 2,878-row catalog). No new Cargo dependency
or bundled third-party data was added in Sprint 12: package counts stayed
296 normal / 462 lock, and HFP encryption reuses the existing `aes`/`sha2`
dependencies. The new trusted surfaces are the PipeWire/WirePlumber HFP
control and capture path, scoped BlueZ `Agent1` pairing callbacks, local
recording encryption key handling at privacy B/C (a separate 0600 local
recording key, never an account/session key), and the explicit HTTPS upload
path in C; they are not a monotone safety improvement.

A 100x risk reduction would require a complete threat model and a verified
trusted computing base, and it would still fail against an adversary who
chooses a new strategy. A change that removes one class of root-code or
network-abuse risk can be worth everything in one threat model and nothing in
another; counting findings can be gamed by renaming them. The app intentionally
executes network tools, moves radios, talks to LAN devices, runs disposable
containers, records local audio at explicit user action and now sends an
explicit WLoc request to Apple and an explicit user-confirmed HFP upload at
privacy C; removing that capability would make it safer and useless.

What is provable is categorical: no generic root runner, no shell, strict CSP,
argv-only execution, no `unsafe`, private 0600/0700 settings/logs/journal/
captures, bounded output/requests/timeouts/captures, helper UID drop and
capability bounding, wiphy-only namespace move, target-only rfkill, regulatory
watchdog/restore, no global `pkill`/`airmon-ng check kill`, shared-adapter
explicit opt-in and transient monitor cleanup, capability matrix hiding
unproven actions, Destructive gate for deauth/WPS, bounded targeted deauth
with broadcast off by default, WPS/PIN redaction, masked adapter MACs in UI,
URL userinfo rejection, process-tree termination, one Safety Mode boundary,
audit level ceiling, destructive home-audit content refused, per-device
intrusive opt-in gated in Rust and Lean, one scope guard that rejects
public/CGNAT/link-local/VPN/loopback/wide targets, gateway containment,
one-attestation scope declaration, off-link ONVIF/UPnP target rejection, XML
entity/XXE rejection, no redirects or body storage in CVE checks,
in-scope-only probes, link-loss cancellation with no auto-resume, search that
never indexes MAC/OUI/serial, share-report redaction at build time, and
migrations that preserve v3/v4/v5/v6/v7/v8/v9 rows. Sprint 08 adds: Arsenal
variables are typed and substituted into one argv element, a template run
requires explicit confirmation and a live Safety Mode check, Hydra/Cameradar
jobs must match Crucible's exact argv shape in `run_job`, RTSP userinfo is
stripped, and the project report removes handshake passphrases/SSIDs/BSSIDs and
secret argv values when redacted while files use `create_new` 0600. Sprint 09
adds: Metasploit content is schema-validated and embedding-guarded; `msf.rs`
has no Safety Mode gate and carries an explicit no-filter/never-run user module
warning; raw console uses the resolved binary with fixed empty argv and a
scrubbed environment; module/session calls use fixed `-q -x` strings and
bounded output; user module archives reject traversal, symlinks and
oversize/duplicate/non-`.rb` entries and install private 0600 files without
running them; msfvenom exact argv and payload/format/host/port allowlists are
validated in `run_job` and output is restricted to the private `payloads`
directory; lab sessions refuse public IPs, host interfaces and mismatched
ports before storing a row, reset clears target state only, replay keeps the
earlier transcript/code and gets a new run id; schema v7 migrates v6 without
losing rows; terminal output is buffered replay-once so fast sessions do not
lose data. Sprint 10 adds: lab content is schema-validated and
embedding-guarded; lab networks are `--internal --disable-dns` with
loopback-only published ports; targets run with `--cap-drop ALL`,
`no-new-privileges`, equal memory/swap, CPU/PID/nofile/tmpfs/runtime limits,
no host mounts/devices, a container-netns low-port sysctl and an inspect guard;
rootless-netns nft rules drop link-local egress and any discovered gateway; the
target guard rejects public IPs, host interfaces/IPs, the default gateway,
loopback and out-of-subnet targets; images are digest-pinned and
`--pull=never`, with explicit confirmed digest approval for pulls; local builds
run in a private 0600 scratch context with `--no-cache --pull=never`; exploit
scripts carry an env token/CIDR guard and run only in an ephemeral attacker
container on the lab network; reset removes containers/network/volumes/ports/
nft and replay preserves the old record/transcript with a new run id; orphan
cleanup is label-scoped; Safety Mode has no gate in `lab.rs`/`lab_content.rs`;
lab content guard rejects CC BY-NC-SA and missing warnings/tests/pins; the
embedded target shell is fixed-argv `podman exec -it` with a bounded
transcript. Sprint 11 adds: BLE scans only on an explicit action, Fast Pair is
the default filter and all-BLE requires privacy acknowledgement, advertisement
history dedupes by payload hash/4 dBm bucket with 24 h retention and purge,
addresses are masked in UI/evidence/exports, malformed Fast Pair payloads are
data not panics, the model database is embedded/licence-checked/on-curve and
missing keys fail closed before connect, write-ACK-only and pairing-mode
advertisements are never Vulnerable, KBP requests are verified for address/salt
and responses decrypted/validated by type/address, `guarded_write` with
`LabScope` is the single write gateway (verify scope forbids passkey/account
key/Pair), the lab chain requires Destructive and one named 10-minute lab
target cleared/cancelled on Safety Mode drop, no flood API exists, one
account-key write is allowed, account/session keys are zeroized and never
stored/logged/exported, simulator modes are loopback-only and discard validated
keys, GeoMac pins/imports validate every row before insert with dedupe/caps,
WLoc uses fixed-argv HTTPS curl with a private 0600 request file and explicit
single-BSSID action (no pin on miss), exports escape XML/CSV and guard formula
prefixes, mask BSSIDs by default with explicit opt-in, and write private 0600
`create_new` files without upload; schema v9 migrates v8 without losing rows.
Sprint 12 adds: BLE privacy levels A/B/C persist only the policy and keep
account/session keys never persisted/logged/exported/uploaded at every level;
HFP diagnostics use fixed-argv `pactl -f json` with a scrubbed environment
plus only the resolved user runtime directory; capture requires Destructive
Safety Mode, a privacy-scope-checked target (lab-only at A/B, explicit normal
devices at C), and a verified `bluez5` `Audio/Source` `bluez_input.*` node
matching the target address with HFP profile/codec, refusing host microphones
and other devices; capture uses fixed-argv `pw-record` mono s16, 1-60 s and
4 MiB caps, private 0600 `create_new` temp/final files, WAV finalization,
silence rejection, SHA-256 metadata, delete on stop unless explicitly kept,
explicit delete, AES-256-CTR + HMAC-SHA256 authenticated `.cruhfp` recordings
at B/C with a separate private 0600 local recording key, Safety Mode drop and
privacy-level change cancellation, and schema v10 `ble_hfp_recordings` with no
account/session/key columns migrating v9; upload requires privacy C,
Destructive mode, explicit per-run confirmation and a validated HTTPS endpoint
with fixed curl `--proto =https`, TLS 1.2, timeout and file cap, with temp
upload files always removed and upload status audited; real BlueZ pairing
registers a never-default scoped `Agent1`, explicitly denies pin/passkey/
authorization/service requests, validates the target address and six-digit
passkey, refuses already-paired devices, and aborts/unregisters on rejection or
disconnect. Those are invariants with tests, not a multiplier.

### Why zero bugs, zero errors and zero warnings cannot be proven

Rice's theorem: every non-trivial semantic property of partial computable
functions is undecidable. "This program is correct for all inputs" is
non-trivial; program equivalence is undecidable. A finite suite samples inputs.
The compiler, kernel, WebKit, hardware, firmware, BlueZ, PipeWire, curl,
container runtime and external tools are additional assumptions. "Zero errors"
for all runtime inputs and "zero warnings" for all future compilers and linters
cannot be proven either; even compiler diagnostics are finite checks against
one toolchain and one set of flags.

At this commit the gate has **zero known failing checks and zero known
compiler/lint warnings**: `scripts/test.sh` is green (three consecutive runs),
release build has no warnings, clippy runs with `-D warnings`, ESLint with
`--max-warnings 0`, `cargo fmt --check` passes, and `scripts/models.sh`
typechecks both Lean models. That is a statement about the checks that ran, not
a universal zero.

This is empirical, not only theoretical. Before Sprint 07, four bugs escaped
green gates: the M2A raw-stdout Nuclei bug, ten M2B audit findings (one medium
and nine low), the M2.5 stale `included` bug, and the Sprint 06 schema-v3
migration crash (`CREATE INDEX jobs_audit_idx` before `audit_id`). Sprint 07
added five defects that the unit suite alone did not catch until real
hardware/app/lab testing; all were fixed and locked before the final gate and
CI. Sprint 08 added two defects caught during development and before the final
gate: template and target validation trimmed trailing control characters
(`PORT="80\n"` was accepted until the variable validation test;
`127.0.0.1\n` was accepted by Hydra/Cameradar target validation), and the Hydra
IPv6 plan produced `ssh://[::1]:22` that its own `validate_job_args` rejected.
Both were fixed and locked with
`variable_values_are_validated_and_never_split_arguments`,
`plan_validates_the_target_and_builds_exact_args`, and the IPv6 assertion in
`plan_validates_single_credentials_and_service_url`. Sprint 09 added four
defects caught during development and the real-app proof before the final gate
and CI: the lazy Metasploit page lacked xterm/terminal CSS so the PTY rendered
blank; terminal output emitted before a React view subscribed was lost (fixed
with replay-once terminal buffering and `terminal-buffer.test.ts`); an instant
msfvenom job exited before `activePayloadRef` was set and left the payload
`running` (fixed by rechecking `listJobs` after setting the ref and re-verified
in the real app); and replay left the earlier session selected while the Lab
page still said there was no MSF lab profile/session store (fixed by selecting
the new replay session and correcting the copy). Sprint 10 added five defects
caught during development, the live Podman proofs and the real-app proof before
the final gate and CI: the local build cache reused the vulnerable
`ENV VARIANT` layer for the patched image without `--no-cache`; `php:8.4.26-apache`
could not bind port 80 under `--cap-drop ALL` (fixed with the container-netns
`net.ipv4.ip_unprivileged_port_start=0` sysctl and guard); rootless internal
networks with `--disable-dns` assign `10.42.<n>.1` to the first container and
have no gateway (fixed target guard and gateway-aware nft rules); switching
labs kept another lab's active session in the workbench (fixed with a page
filter and test); and subnet conflict retry only matched "already
exists/overlap/conflict", missing Podman's "already used" message (fixed with
`network_conflict_message` and a test). Sprint 11 added seven defects caught
during development, the real-app proof and proof review before the final gate
and CI: the basic KBP response salt width was initially treated as 7 bytes
instead of 9 (fixed and locked by the basic/extended round-trip test); WLoc
MAC normalization reused a colon-only parser and rejected hyphenated BSSIDs
(fixed with separator-tolerant 12-hex normalization); imported GeoMac pins
without a source were tagged `import` instead of deriving lookup/scan/cracked
from the category (fixed by `normalize_source(None, category)`); BLE name
sanitisation left a trailing space after removing a control character (fixed
by trimming after filtering); the main frontend chunk crossed Vite's 500 kB
warning after adding BLE/GeoMac wiring (fixed by lazy-loading ToolboxPage,
SettingsPage, CvePage and HomeAuditPage, main 469.95 kB); the BLE verification
history table allowed long reasons to overlap the Action column and push
"View evidence" off-screen (fixed with fixed table layout and a higher
specificity wrapping rule, re-verified in the final screenshot); and the first
simulator screenshot included the host adapter's real Bluetooth address
(redacted before commit). Sprint 12 added three defects caught during
development and the real-app proof before the final gate and CI: PipeWire
`pactl`/`pw-record` lost `XDG_RUNTIME_DIR` under the scrubbed command
environment and failed with `Connection refused` in the real app (fixed with
`capture_argv_with_env` passing only the resolved user runtime directory,
locked by `capture_with_env_passes_the_wire_runtime_directory_after_scrubbing`);
`parse_pactl_info_json` preferred `server_string` (socket path) over
`server_name` (`PulseAudio (on PipeWire 1.6.12)`), fixed and re-verified
live; and pairing address normalization passed a separator-stripped 12-digit
string to colon-only `mac_to_bytes`, fixed with direct hex parsing and locked
by `scoped_agent_only_confirms_the_lab_target_with_a_six_digit_passkey`. The
historical total is now 30 recorded defects. All were fixed before the final
gate; tests, guards and the proof lock them.

The 391 Rust and 226 frontend tests establish zero known failing checks at
this commit, not zero bugs for all inputs. A green gate is evidence, not a
proof.

### What can be guaranteed

- Budgets: Doctor cold <= 50 ms (measured 9.695-15.668 ms) and warm <= 5 ms
  (1.285-1.361 ms); terminal open <= 2 ms (0.705-0.869 ms); DB list <= 5 ms
  (0.153-0.165 ms); FTS <= 50 ms (3.001-3.445 ms); log tail <= 1 ms
  (0.048-0.094 ms); the direct WiFi helper self-check is a privileged
  boundary, not a latency budget.
- Startup in headless Sway software rendering: warm schema v10 134-151 ms
  window and 1240-1280 ms paint; the v4-to-v10 migration set measured 180 ms
  window and 1311 ms paint on its first run, then 157 ms/1307 ms and
  157 ms/1297 ms (overall 157-180 ms window, 1297-1311 ms paint). The
  earlier Hyprland run measured 155-192 ms window and 618-682 ms paint; the
  first-content budget is a target for the reference Hyprland host, not
  headless software rendering.
- Home Audit synthetic `/24` scan stage: 2.028-2.553 s from the three
  completed persisted Safe/Intrusive/retest runs, well under the 10-minute
  budget; link-loss abort in 2.754 s with partial evidence kept. The audit
  code is unchanged from Sprint 06; no live audit was rerun in this proof.
- WiFi real proof: isolated MT7612U session with `wlo1` route/gateway intact;
  monitor channel 6; injection probe passed in 9.055 s; 10 s capture stored
  private 0600 PCAP/CSV; MAC change/restore; clean stop restored
  NetworkManager, managed type and `wlo1`; kill -9 + relaunch recovered
  namespace/journal automatically; hwsim lab handshake verified and cracked
  to `cruciblelabpass` (`docs/proof/sprint-07-wifi.md`). Not rerun here.
- M4A, Sprint 09, Sprint 10 and Sprint 11 real app proofs remain in
  `docs/proof/sprint-08-m4a.md`, `docs/proof/sprint-09-msf.md`,
  `docs/proof/sprint-10-lab.md` and `docs/proof/sprint-11-ble-geomac.md`; not
  rerun here. Sprint 12 real app proof
  (`docs/proof/sprint-12-ble-hfp.md`): headless Sway release binary, schema
  v10; Settings privacy C saved, Safety Mode Destructive; real PipeWire
  diagnostics showed `PulseAudio (on PipeWire 1.6.12)`, 0 BlueZ audio cards
  and 6 source nodes with source not verified; synthetic masked target
  `AA:BB:CC:**:**:**` was refused with the host-microphone refusal and
  fail-closed note, no capture directory or recording row was created;
  screenshots `docs/screenshots/m5-settings-ble-privacy.png`,
  `m5-ble-hfp-diagnostics.png`, `m5-ble-hfp-failclosed.png`; no physical
  headset or Fast Pair accessory was attached.
- Categorical security invariants listed above, with tests for template
  validation/confirmation/mode gates, exact Hydra/Cameradar/msfvenom argv,
  RTSP userinfo stripping, report redaction and private exclusive files,
  Metasploit content/wiring guards, private module/payload install, lab target
  guard/reset/replay, terminal event buffering, Sprint 10 lab
  content/wiring/isolation/limits/licence guards and live Podman proofs,
  Sprint 11 BLE content/wiring guards (single write gateway, no flooding,
  Safety Mode gates, simulator modes, no persistence), BLE parser/crypto/
  simulator/scope tests, GeoMac WLoc/import/export/redaction/private-file
  tests and `check_geomac_wiring`, and Sprint 12 `check_hfp_wiring` (privacy
  policy, never-persisted keys, source verification, bounded private capture,
  authenticated encryption, HTTPS upload gate, scoped pairing agent,
  cancellation, schema v10).
- Quality evidence: 391 Rust passed + 226 frontend = 617 passing tests
  (12 Rust ignored), Lean Safety mode, audit model (780-line differential) and
  WiFi model (336-line differential), twelve CVE entries, two Arsenal
  templates, four curated MSF presets plus two guided exercises, eleven lab
  content entries (84 files, 2,790 lines), two BLE content files (3,183 lines:
  25 keyed models and 2,878 catalog rows), thirteen variants x three fixtures,
  real Home Audit `/24` runs in `plan/sprint-05.md` and `plan/sprint-06.md`,
  real WiFi proof in `docs/proof/sprint-07-wifi.md`, M4A proof in
  `docs/proof/sprint-08-m4a.md`, Sprint 09 proof in
  `docs/proof/sprint-09-msf.md`, Sprint 10 proof in
  `docs/proof/sprint-10-lab.md`, Sprint 11 proof in
  `docs/proof/sprint-11-ble-geomac.md`, Sprint 12 proof in
  `docs/proof/sprint-12-ble-hfp.md`, screenshots
  `docs/screenshots/m4a-arsenal.png`, `m4a-hydra.png`, `m4a-cameradar.png`,
  `m4a-reports.png`, `m4-msf-normal.png`, `m4-msf-modules.png`,
  `m4-msf-lab.png`, `m4b-lab-catalog.png`, `m4b-lab-image-review.png`,
  `m4b-lab-workbench.png`, `m4b-lab-replay.png`, `m4b-lab-shell.png`,
  `m5-ble-safe-simulator.png`, `m5-ble-gatt.png`, `m5-ble-lab-target.png`,
  `m5-ble-evidence.png`, `m5-geomac-map.png`, `m5-geomac-wloc-export.png`,
  `m5-settings-ble-privacy.png`, `m5-ble-hfp-diagnostics.png`,
  `m5-ble-hfp-failclosed.png`, CI green, zero known gate warnings.
- Residual risk: Linux/WebKit/SQLite/NetworkManager/cfg80211/USB WiFi
  firmware/BlueZ 5.88/PipeWire 1.6.12/WirePlumber/`pactl`/`pw-record`/curl/
  external tools/root helper; rootless Podman/netavark/conmon/crun/pasta/
  rootlessport/nft and the pulled container images expand the TCB; local lab
  build recipes can invoke package managers/network fetches; the BLE model
  data, crypto crates and bundled map geometry expand the data/dependency
  base; Hydra, Cameradar, `msfconsole` and `msfvenom` absent on the reference
  host; no physical HFP headset or vulnerable/patched Fast Pair accessory was
  tested, so real SCO/audio capture and the real end-to-end pairing/account-key
  lab chain remain fixture/simulator proven while the scoped `Agent1` policy
  and cleanup are unit-tested and host diagnostics/fail-closed are app-proven;
  external HFP upload was not exercised against a live endpoint; Apple WLoc is
  undocumented and the live proof returned no location; Tier 1 CVE images
  beyond PHP2Shell start/cgroup containment and Shellshock digest pull were
  not exercised live, and Spring4Shell/React2Shell/Shellshock carry explicit
  `patchedRecipe` notes instead of a published pinned patched image; raw
  msfconsole is unfiltered; full mutation report not completed (Tauri rebuild
  cost), Lean not installed in CI, real RF deauth/WPS and physical
  shared-adapter mode not rerun, full IEEE OUI database and token-bucket
  timing still pending. The Home Audit timing is from persisted synthetic
  events because the audit code is unchanged.

### Reproduce

```sh
scripts/bench.sh
scripts/bench-sprint2.sh
scripts/test.sh
npm run lint
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --all-features -- -D warnings
python3 scripts/guards.py
scripts/models.sh
npx tauri build --no-bundle
cargo test --manifest-path src-tauri/Cargo.toml --lib ble
cargo test --manifest-path src-tauri/Cargo.toml --lib geomac
cargo test --manifest-path src-tauri/Cargo.toml --lib ble::hfp
```

The benchmark scripts were run three times each sequentially (Doctor and
product tables); the floor commands were run three times each (sysfs median
over 500 open/read/close cycles of `/sys/class/net/wlo1/operstate`; helper
self-check with `{"verb":"self-check"}` on stdin). Startup was measured with
`/tmp/proof-startup-s8.sh` on a headless Sway output at 1920x1080. The
migration set copied `/tmp/s6-proof/state/data` (schema v4) to
`/tmp/opencode/proof-s12/state-migrate`; the first run migrated it to v10
(180 ms window, 1311 ms paint) and the next two measured 157 ms/1307 ms and
157 ms/1297 ms. The warm set `/tmp/opencode/proof-s12/state-warm` was copied
from `/tmp/opencode/proof-s11/state-warm` (schema v9), migrated once
unmeasured to v10, then measured at 134-151 ms window and 1240-1280 ms paint
(a busy pass with paint outliers was repeated after warmup). Rebuild the
release with `npx tauri build --no-bundle` after the release benchmark scripts
and before measuring startup, because `cargo test --release` overwrites
`target/release/crucible` with a build that points at `devUrl`. The Home Audit
timing comes from the persisted events of the synthetic `10.60.0.0/24` runs in
`/tmp/s6-proof`; its fixtures are in `scripts/audit_fixture.py`. WiFi timings
and behavior come from `docs/proof/sprint-07-wifi.md`; Sprint 10 live proofs
and real-app details are in `docs/proof/sprint-10-lab.md`; Sprint 11 live
proofs, screenshots and defects are in `docs/proof/sprint-11-ble-geomac.md`;
Sprint 12 HFP/privacy/pairing details are in
`docs/proof/sprint-12-ble-hfp.md`.

## Proof run: product, Doctor and tests, after Sprint 13 (M5B lab library, `.crucible` packages and capability gates)

Date: 2026-12-17. Code at `a6da411` (Sprint 13 feature commit `6636b46`,
host-budget test fix `ab7bcea`, deterministic BLE test fix `6e09ac5`, proof
records `692526f`/`06a2ca2`/`a6da411`). The measurements were taken on the
working tree with the same source after the Sprint 13 gate and CI runs were
green. CI runs 49955744520 (3m53s on `6e09ac5`) and 49956378649 (3m59s on
`a6da411`) are green; earlier Sprint 13 runs 49953438999 (5m2s on `ab7bcea`)
and 49954304581 (4m35s on `692526f`) were green, while 49952587608 and
49955023037 exposed two test defects recorded below. CI run 50036841899 is
green in 4m58s on proof commit `9b92ded`. This section supersedes the
post-Sprint-12 numbers above.

Environment: the same Arch/Omarchy reference host with rootless Podman 6.2.1,
BlueZ 5.88 (`hci0`), PipeWire 1.6.12, WirePlumber, `pactl`
(17.0-134-g77d25), `pw-record`, curl 8.23.0, rustc/cargo 1.100.0, Node
v26.14.0 and npm 11.21.3. No Tier 2 image was pulled during Sprint 13; the six
new concept labs were built and run live against the local pinned Python
image. Startup used the release binary built with
`npx tauri build --no-bundle` (158,807 ms, zero warning/error lines,
13,993,448 bytes, SHA-256
`50b32e521a4cddbca1458a592100d71d7ed4d3527b8933b79e7e0b6ef0468c89`) in a
headless Sway output at 1920x1080 with software rendering. Window mapping was
polled with `swaymsg`; the first painted frame used `grim` and `identify`.
Benchmarks are warm release-mode tests; ranges are three runs unless stated.
The release helper was 2,977,768 bytes at
`src-tauri/target/release/crucible-helper`, SHA-256
`d7c47197d7a4c4525dd0b8ac804a0f6e378a1dde1a38b9e3eb74afaca0613c00`; the
installed root helper at `/usr/lib/crucible/crucible-helper` remained the
manually installed older Sprint 07 binary. The `sudo` timestamp was expired:
`sudo -n true` failed closed (status 1, password required) in 7-8 ms warm
(33 ms on the first cold run), and the direct helper self-check was measured
as the user with the JSON request on stdin (30-spawn median 0.891 ms,
0.666-1.079 ms; status 0) instead of through sudo.

Startup used fresh data sets under `/tmp/opencode/proof-s13`. The migration
set copied the Sprint 06 schema-v4 `/tmp/s6-proof/state/data` into
`state-migrate-2`; its first run migrated it to schema v11 (175 ms window,
1206 ms paint) and the next two measured 144 ms/1185 ms and 160 ms/1445 ms
(overall 144-175 ms window, 1185-1445 ms paint). An earlier migration run
under host load measured 319 ms window and 1483 ms paint, followed by
144 ms/1263 ms and 150 ms/1247 ms. The warm set `state-warm` copied
`/tmp/opencode/proof-s12/state-warm` (schema v10); one unmeasured run migrated
it to v11 (204 ms/1378 ms, 198 ms/1341 ms, 156 ms/1297 ms), then a first
measured pass under load measured 147-178 ms window and 1247-1402 ms paint,
and a repeat after load dropped measured 133-153 ms window and 1186-1222 ms
paint (two warm passes 133-178 ms window, 1186-1402 ms paint; final pass
133 ms/1191 ms, 153 ms/1222 ms and 144 ms/1186 ms). The Home Audit timing is
from the persisted synthetic `10.60.0.0/24` events in `/tmp/s6-proof` because
the audit code did not change in Sprint 07 through 13: the three completed
scans have `scan_started` to `scan_completed` durations 2547 ms, 2553 ms and
2028 ms (range 2.028-2.553 s), and the link-loss audit has `scan_started` to
`link_lost` 2754 ms. WiFi injection and capture values are unchanged from the
Sprint 07 real MT7612U proof in `docs/proof/sprint-07-wifi.md`. The release
build must be rebuilt with `npx tauri build --no-bundle` after the release
benchmark scripts and before measuring startup: `cargo test --release`
overwrites `target/release/crucible` with a build that points at `devUrl`
(`localhost:1420`) instead of the bundled frontend.

### Product

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| first window mapped | 133-153 ms warm v11 final pass (two passes 133-178 ms); v4-to-v11 migration first 175 ms, then 144/160 ms | 1.33-1.53 ms / 1.44-1.75 ms | WebKit/GTK window creation; migration set includes v4 to v11 |
| first painted frame | 1186-1222 ms warm v11 final pass (two passes 1186-1402 ms); migration 1185-1445 ms (first 1206 ms) | 11.86-12.22 ms / 11.85-14.45 ms | WebKit layout, paint and compositing |
| terminal open + close | 0.597-0.729 ms (runs 0.729, 0.642, 0.597) | 5.97-7.29 us | fork/exec + PTY allocation |
| `list_jobs` (10k jobs, 50 rows) | 0.155-0.271 ms (runs 0.155, 0.271, 0.264) | 1.55-2.71 us | one indexed SQLite query + mutex |
| FTS search (10k documents) | 3.184-3.258 ms (runs 3.205, 3.258, 3.184) | 31.84-32.58 us | FTS tokenizer + query + mutex |
| job log tail (8 MB, 100 lines) | 0.051-0.091 ms (run 1 outlier 0.091; runs 2-3 0.051, 0.052) | 0.51-0.91 us | 64 KiB window open/seek/read/close |
| same 8 MB, full read | 3.236-4.488 ms (runs 4.488, 3.236, 3.379) | 32.36-44.88 us | linear read of the whole file |
| Home Audit scan stage (synthetic /24, persisted events) | 2028-2553 ms | 20.28-25.53 ms | three concurrent 1.5 s discovery windows + probes |
| `crucible-helper self-check` (direct user run) | 30-spawn median 0.891 ms (0.666-1.079 ms per spawn), status 0 | 8.91 us | process spawn + exec |
| `sudo -n true` (timestamp expired) | 7-8 ms warm (33 ms first), status 1 | 0.07-0.08 ms | sudo/polkit path + process spawn |
| WiFi injection probe on MT7612U (unchanged) | 9.055 s | 90.55 ms | bounded 30-try probe runtime |
| WiFi capture (unchanged) | 10 s requested | 100 ms | deliberate bounded observation window |

The window target is below the cost of creating and painting a WebKit window
before the first Crucible frame. The paint target is roughly one hundredth of
the measured frame. The terminal target is 5.97-7.29 us, below one
`/usr/bin/true` spawn (1 ms; a cold nmap/ip query costs 3-12 ms) and one
helper spawn (0.891 ms median); the DB list target (1.55-2.71 us) is below one
sysfs open/read/close (median 3.365 us, 3.141-117.085 us); the FTS target
(31.84-32.58 us) is below a simple indexed SQLite list query (155-271 us); the
log-tail target (0.51-0.91 us) is below one open/seek/read/close sequence.

At 8 MB the fixed-window tail is 49.3-65.0x faster than reading the whole
file across paired runs (4.488/0.091 = 49.3x, 3.236/0.051 = 63.5x,
3.379/0.052 = 65.0x); using run extremes the ratio is 35.6-88.0x (max full
read / min tail = 4.488/0.051 = 88.0x; min full read / max tail =
3.236/0.091 = 35.6x). Even the extreme outlier ratio stays below 100x, and
the paired runs are 49-65x; the ratio grows with file size, but that is an
implementation comparison, not 100x faster than the current tail itself.

The Home Audit scan contains three concurrent 1500 ms discovery windows
(mDNS, SSDP and ONVIF), already 59-74 times the 100x target before Nmap, HTTP,
TLS, RTSP or ONVIF probes. The real injection probe and a requested 10 s
capture have their own deliberate runtime; their 100x targets are below tool
startup and the observation-window semantics. The direct helper self-check
target of 8.91 us is below a single `/usr/bin/true` spawn (1 ms) and the
helper self-check itself (0.891 ms median); the sudo-invoked path is a
privileged boundary, not a latency budget.

### Doctor

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| `doctor.build_report` cold | 12.101-14.456 ms | 121.01-144.56 us | version probes for installed tools + adapter/sysfs collection |
| `doctor.build_report` warm | 0.976-1.136 ms | 9.76-11.36 us | adapter/sysfs collection + version cache |
| `tools.detect_all` cold | 9.893-13.185 ms | 98.93-131.85 us | process spawn per installed tool |
| `tools.detect_all` warm | 0.073-0.136 ms | 0.73-1.36 us | in-memory cache lookup |
| `adapters.collect` | 1.010-1.094 ms | 10.10-10.94 us | directory + sysfs reads |
| `settings.get` median | 0.0000-0.0001 ms | 0-1 ns | function call + mutex |
| one `/usr/bin/true` spawn | 1 ms (all three runs) | 10 us | kernel fork/exec |
| one `nmap --version` | 3-12 ms (first 12; warm 3-4) | 30-120 us | external binary startup |
| one sysfs open/read/close | median 3.365 us (3.141-117.085) | 0.03365 us | kernel + filesystem |
| one `ip -4 route show` query | 1-4 ms | 10-40 us | external binary startup |
| one `sudo -n true` | 7-8 ms warm (33 ms first), status 1 | 0.07-0.08 ms | sudo/polkit path + process spawn |
| `crucible-helper self-check` (direct user run) | 30-spawn median 0.891 ms (0.666-1.079 ms) | 8.91 us | process spawn + exec |

Cold Doctor cannot reach 121.01-144.56 us because one `/usr/bin/true` costs
1 ms (7-10 times the whole target), one `nmap --version` costs 3-12 ms and the
installed-tool probes themselves run in that cold path. Cold tool detection
cannot either, for the same spawn floor. Warm Doctor cannot reach
9.76-11.36 us because `adapters.collect` alone costs 1.010-1.094 ms and the
warm cache only removes the version probes, not adapter/sysfs collection.
`settings.get` is already a lock and clone; a 0-1 ns path is below the cost of
the mutex and function call. Audit scope also starts trusted `ip` processes;
one query is 1-4 ms, already above the Home Audit scan target before any
network probe.

Removing the external probes, adapter evidence or root helper boundary would
make the Doctor faster and useless. The fixed floor is the evidence itself.

### Tests

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| full `scripts/test.sh` gate (warm) | 13421-20529 ms across four warm runs (first run after release-benchmark builds 118658 ms cold) | 134.21-205.29 ms | guards + lint + build + compile + Lean models |
| release build (`npx tauri build --no-bundle`) | 158807 ms | 1588.07 ms | rustc/link + WebKit release build |
| `guards.py` alone | 709-777 ms | 7.09-7.77 ms | Python startup + file scan + pack/Arsenal/MSF/lab/BLE/HFP/GeoMac guards |
| `npm run lint` | 1578-1644 ms | 15.78-16.44 ms | Node startup + ESLint |
| `npm run build` | 4370-4725 ms | 43.70-47.25 ms | Node startup + Vite/TypeScript |
| Rust test run (`cargo test`) | 6680-6843 ms | 66.80-68.43 ms | cargo + 403 Rust tests + Lean differentials |
| `scripts/models.sh` | 1675-1740 ms | 16.75-17.40 ms | Lean typecheck of both models |
| `cargo fmt --check` | 445-490 ms | 4.45-4.90 ms | rustfmt process |
| `cargo clippy -D warnings` | 168-211 ms | 1.68-2.11 ms | cargo + rustc |
| one `python3 -c pass` | 9-11 ms | 0.09-0.11 ms | Python startup |
| one `node -e 0` | 21-25 ms | 0.21-0.25 ms | Node startup |
| one `cargo --version` | 7 ms (all three) | 0.07 ms | cargo startup |

The gate now runs **633 passing tests** (403 Rust passed + 230 frontend; 13
Rust tests are ignored manual benchmarks or environment-specific checks).
At the 100x target of 134.21-205.29 ms, each test would have 212.0-324.3 us
including guard, lint, build, compilation and both Lean models; the current
run is about 21.2-32.4 ms per test. `cargo fmt --check` alone takes 445-490 ms,
2.2-3.7 times the entire gate target; `clippy` alone takes 168-211 ms
(0.8-1.6x); `guards.py` takes 709-777 ms (3.5-5.8x); `scripts/models.sh`
takes 1.675-1.740 s (8.2-13.0x); `npm run lint` takes 1.578-1.644 s
(7.7-12.2x); `npm run build` takes 4.370-4.725 s (21.3-35.2x); the Rust test
run takes 6.680-6.843 s (32.5-51.0x). Even making every test free would leave
the gate above its 100x target. The release build target of 1588.07 ms is
about one hundredth of the measured 158.8 s rustc/link/WebKit build.

### Why 100x faster is impossible, formally

Amdahl's law: if a fraction of a workload has a fixed cost `F`, the optimized
time cannot be below `F`. If the current time is `T`, 100x faster requires
`T/100 >= F`, or `F <= T/100`. In the tables above the fixed floor is already
above `T/100` on the dominant paths of all three layers:

- **Product:** WebKit window creation and paint (1.33-1.53 ms / 11.86-12.22 ms
  targets vs 133-153 ms / 1186-1222 ms warm actual; migration first 175 ms /
  1206 ms), fork/exec + PTY (5.97-7.29 us target vs 0.597-0.729 ms), the
  SQLite/FTS prepare/step and mutexes (1.55-2.71 us and 31.84-32.58 us targets
  vs 0.155-0.271 ms and 3.184-3.258 ms), the log-tail syscall (0.51-0.91 us
  target), the Home Audit's three 1.5 s discovery windows (20.28-25.53 ms
  target), the helper process boundary (8.91 us target vs 0.891 ms median
  direct, 7-8 ms sudo warm), the real injection probe (9.055 s vs 90.55 ms
  target) and the 10 s capture window (vs 100 ms target).
- **Doctor:** external `--version` processes for installed tools, adapter
  sysfs reads (1.010-1.094 ms), the mutex/function-call floor of settings,
  trusted `ip` queries for audit scope, and sudo/helper startup.
- **Tests:** rustfmt, clippy, Python startup, Node startup, cargo, the compiler,
  release linking and two Lean model typechecks. These run once per gate
  regardless of test count.

Only paths whose fixed floor is negligible can beat 100x. The only such
observed comparison remains the fixed-window log tail relative to a full-file
read (49.3-65.0x across paired runs at 8 MB, 35.6-88.0x using run extremes,
growing with file size), which is an alternative implementation, not 100x
faster than the current tail. The release build target is 1588.07 ms while the
actual toolchain/link step is 158.807 s, and the gate target is smaller than
`cargo fmt --check` alone (445-490 ms) and `clippy` alone (168-211 ms) for
most of its range. A micro operation could be rewritten in theory, but the
product, Doctor and gate are dominated by floors outside the rewritten code.

### Why "100x safer" is not a statement

Security is a partial order over threats and properties, not a ratio scale. The
trusted computing base now includes Linux, 300 normal Rust packages (467
packages in `Cargo.lock` including build and dev dependencies), 144 dynamic
system libraries for the app (5 for the helper) including WebKitGTK,
JavaScriptCoreGTK, GTK, GLib, libsoup, libc, Wayland/X11, SQLite, Rust std, the
root-owned `crucible-helper` binary, Linux network namespaces,
cfg80211/mac80211 and the MT7612U driver/firmware, NetworkManager,
sudo/pkexec, external tools including Nmap, `ip`, `iw`, `rfkill`, `nmcli`,
`ethtool`, `openssl`, `airodump-ng`, `aireplay-ng`, `aircrack-ng` and
`curl` 8.23.0, `pactl` 17.0-134-g77d25 / `pw-record` / PipeWire 1.6.12 /
WirePlumber, and rootless Podman 6.2.1 with its container stack (netavark,
conmon, crun, pasta, rootlessport, nftables) plus the pinned lab images
pulled for earlier proofs (`python:3.12-alpine`, `gcc:14-bookworm`,
`php:8.4.26-apache`, `vulhub/bash:4.3.0-with-httpd`). BlueZ 5.88 /
bluetoothd / D-Bus and `bluer` are in the BLE runtime path; Sprint 12 adds the
scoped `org.bluez.Agent1` pairing path and HFP PipeWire/BlueZ audio capture to
that base. The BLE model metadata and keys come from the bundled KU Leuven
WhisperPair artifact (CC BY 4.0) and the GeoMac outline from bundled Natural
Earth data. Hydra, Cameradar, `msfconsole` and `msfvenom` are registered
optional tools and are absent on the reference host. Sprint 13 adds the
`.crucible` package parser/installer and authoring path (zip caps, checksum
and Ed25519 verification, signer-key pinning, unsigned policy gating, private
`create_new` installs, no execution/upload/auto-start), the local author
signing key (`data/crucible/lab/signing.key`, private 0600), the
user-supplied-media approval gate for proprietary labs (`lab_media_acks`,
never-pull/redistribute policy) and five Rust packages from
`ed25519-dalek` (`ed25519-dalek`, `ed25519`, `curve25519-dalek`,
`curve25519-dalek-derive`, `fiat-crypto`), taking the package counts to 300
normal / 467 lock. Lab content is now 29 labs, 228 files and 7,383 lines
(including 12 Tier 2 CVE entries whose images are referenced only by pinned
digest or documented as user-supplied media; no proprietary image is bundled).
The app's own code is now **55,537 Rust lines** and **29,933 TypeScript/TSX
frontend lines (37,024 including CSS)** inside that base; Sprint 13 added
3,725 Rust lines and 1,360 frontend lines in the diff from `2beb399` to
`a6da411` (including tests and CSS) and kept 2 bundled BLE content files
(3,183 lines: 25 keyed models and a 2,878-row catalog). None of these
third-party components is verified by this repository. The new trusted
surfaces are zip/package parsing, Ed25519 signature verification, local
signing-key handling, user-supplied proprietary media and the new cryptography
crates; they are not a monotone safety improvement.

A 100x risk reduction would require a complete threat model and a verified
trusted computing base, and it would still fail against an adversary who
chooses a new strategy. A change that removes one class of root-code or
network-abuse risk can be worth everything in one threat model and nothing in
another; counting findings can be gamed by renaming them. The app intentionally
executes network tools, moves radios, talks to LAN devices, runs disposable
containers, records local audio at explicit user action, sends an explicit WLoc
request to Apple and an explicit user-confirmed HFP upload at privacy C, and
now imports `.crucible` packages and can start user-supplied licensed lab
images; removing that capability would make it safer and useless.

What is provable is categorical: no generic root runner, no shell, strict CSP,
argv-only execution, no `unsafe`, private 0600/0700 settings/logs/journal/
captures, bounded output/requests/timeouts/captures, helper UID drop and
capability bounding, wiphy-only namespace move, target-only rfkill, regulatory
watchdog/restore, no global `pkill`/`airmon-ng check kill`, shared-adapter
explicit opt-in and transient monitor cleanup, capability matrix hiding
unproven actions, Destructive gate for deauth/WPS, bounded targeted deauth
with broadcast off by default, WPS/PIN redaction, masked adapter MACs in UI,
URL userinfo rejection, process-tree termination, one Safety Mode boundary,
audit level ceiling, destructive home-audit content refused, per-device
intrusive opt-in gated in Rust and Lean, one scope guard that rejects
public/CGNAT/link-local/VPN/loopback/wide targets, gateway containment,
one-attestation scope declaration, off-link ONVIF/UPnP target rejection, XML
entity/XXE rejection, no redirects or body storage in CVE checks,
in-scope-only probes, link-loss cancellation with no auto-resume, search that
never indexes MAC/OUI/serial, share-report redaction at build time, and
migrations that preserve v3/v4/v5/v6/v7/v8/v9/v10 rows. Sprint 08 adds: Arsenal
variables are typed and substituted into one argv element, a template run
requires explicit confirmation and a live Safety Mode check, Hydra/Cameradar
jobs must match Crucible's exact argv shape in `run_job`, RTSP userinfo is
stripped, and the project report removes handshake passphrases/SSIDs/BSSIDs and
secret argv values when redacted while files use `create_new` 0600. Sprint 09
adds: Metasploit content is schema-validated and embedding-guarded; `msf.rs`
has no Safety Mode gate and carries an explicit no-filter/never-run user module
warning; raw console uses the resolved binary with fixed empty argv and a
scrubbed environment; module/session calls use fixed `-q -x` strings and
bounded output; user module archives reject traversal, symlinks and
oversize/duplicate/non-`.rb` entries and install private 0600 files without
running them; msfvenom exact argv and payload/format/host/port allowlists are
validated in `run_job` and output is restricted to the private `payloads`
directory; lab sessions refuse public IPs, host interfaces and mismatched
ports before storing a row, reset clears target state only, replay keeps the
earlier transcript/code and gets a new run id; schema v7 migrates v6 without
losing rows; terminal output is buffered replay-once so fast sessions do not
lose data. Sprint 10 adds: lab content is schema-validated and
embedding-guarded; lab networks are `--internal --disable-dns` with
loopback-only published ports; targets run with `--cap-drop ALL`,
`no-new-privileges`, equal memory/swap, CPU/PID/nofile/tmpfs/runtime limits,
no host mounts/devices, a container-netns low-port sysctl and an inspect guard;
rootless-netns nft rules drop link-local egress and any discovered gateway; the
target guard rejects public IPs, host interfaces/IPs, the default gateway,
loopback and out-of-subnet targets; images are digest-pinned and
`--pull=never`, with explicit confirmed digest approval for pulls; local builds
run in a private 0600 scratch context with `--no-cache --pull=never`; exploit
scripts carry an env token/CIDR guard and run only in an ephemeral attacker
container on the lab network; reset removes containers/network/volumes/ports/
nft and replay preserves the old record/transcript with a new run id; orphan
cleanup is label-scoped; Safety Mode has no gate in `lab.rs`/`lab_content.rs`;
lab content guard rejects CC BY-NC-SA and missing warnings/tests/pins; the
embedded target shell is fixed-argv `podman exec -it` with a bounded
transcript. Sprint 11 adds: BLE scans only on an explicit action, Fast Pair is
the default filter and all-BLE requires privacy acknowledgement, advertisement
history dedupes by payload hash/4 dBm bucket with 24 h retention and purge,
addresses are masked in UI/evidence/exports, malformed Fast Pair payloads are
data not panics, the model database is embedded/licence-checked/on-curve and
missing keys fail closed before connect, write-ACK-only and pairing-mode
advertisements are never Vulnerable, KBP requests are verified for address/salt
and responses decrypted/validated by type/address, `guarded_write` with
`LabScope` is the single write gateway (verify scope forbids passkey/account
key/Pair), the lab chain requires Destructive and one named 10-minute lab
target cleared/cancelled on Safety Mode drop, no flood API exists, one
account-key write is allowed, account/session keys are zeroized and never
stored/logged/exported, simulator modes are loopback-only and discard validated
keys, GeoMac pins/imports validate every row before insert with dedupe/caps,
WLoc uses fixed-argv HTTPS curl with a private 0600 request file and explicit
single-BSSID action (no pin on miss), exports escape XML/CSV and guard formula
prefixes, mask BSSIDs by default with explicit opt-in, and write private 0600
`create_new` files without upload; schema v9 migrates v8 without losing rows.
Sprint 12 adds: BLE privacy levels A/B/C persist only the policy and keep
account/session keys never persisted/logged/exported/uploaded at every level;
HFP diagnostics use fixed-argv `pactl -f json` with a scrubbed environment
plus only the resolved user runtime directory; capture requires Destructive
Safety Mode, a privacy-scope-checked target (lab-only at A/B, explicit normal
devices at C), and a verified `bluez5` `Audio/Source` `bluez_input.*` node
matching the target address with HFP profile/codec, refusing host microphones
and other devices; capture uses fixed-argv `pw-record` mono s16, 1-60 s and
4 MiB caps, private 0600 `create_new` temp/final files, WAV finalization,
silence rejection, SHA-256 metadata, delete on stop unless explicitly kept,
explicit delete, AES-256-CTR + HMAC-SHA256 authenticated `.cruhfp` recordings
at B/C with a separate private 0600 local recording key, Safety Mode drop and
privacy-level change cancellation, and schema v10 `ble_hfp_recordings` with no
account/session/key columns migrating v9; upload requires privacy C,
Destructive mode, explicit per-run confirmation and a validated HTTPS endpoint
with fixed curl `--proto =https`, TLS 1.2, timeout and file cap, with temp
upload files always removed and upload status audited; real BlueZ pairing
registers a never-default scoped `Agent1`, explicitly denies pin/passkey/
authorization/service requests, validates the target address and six-digit
passkey, refuses already-paired devices, and aborts/unregisters on rejection or
disconnect. Sprint 13 adds: 29 embedded labs are schema-validated and
file-embeddable with original guarded exploits and per-variant pinned
bases/images; wrong-architecture, low-CPU and low-memory hosts hide heavy or
incompatible labs (GitLab hidden at the 8 GB budget test); user-supplied
proprietary media must be non-redistributable with a licence notice, has no
pull plan, `pull_image` refuses it, and `lab_start` refuses until the notice
SHA-256 is acknowledged in `lab_media_acks`; `.crucible` packages are zip
containers capped at 32 MiB / 512 entries / 2 MiB per entry / 16 MiB expanded,
reject absolute/`..`/backslash/control names, symlinks, duplicates, extra or
missing files, verify complete SHA-256 checksums and Ed25519 signatures over
`checksums.sha256`, require a pinned signer key per author or explicit pin,
require global unsigned policy or one-time trust for unsigned packages, install
only selected labs with private 0600 `create_new` files, never execute, upload
or auto-start, and reject already-bundled ids; authoring validates the whole lab
in memory before writing and stores the local Ed25519 signing key private 0600;
schema v11 adds `lab_packages`, `lab_trusted_keys` and `lab_media_acks` and
migrates v10 without losing rows. Those are invariants with tests, not a
multiplier.

### Why zero bugs, zero errors and zero warnings cannot be proven

Rice's theorem: every non-trivial semantic property of partial computable
functions is undecidable. "This program is correct for all inputs" is
non-trivial; program equivalence is undecidable. A finite suite samples inputs.
The compiler, kernel, WebKit, hardware, firmware, BlueZ, PipeWire, curl,
container runtime, cryptography crates and external tools are additional
assumptions. "Zero errors" for all runtime inputs and "zero warnings" for all
future compilers and linters cannot be proven either; even compiler diagnostics
are finite checks against one toolchain and one set of flags.

At this commit the gate has **zero known failing checks and zero known
compiler/lint warnings**: `scripts/test.sh` is green (five consecutive runs,
including the four warm timed runs), release build has no warnings, clippy
runs with `-D warnings`, ESLint with `--max-warnings 0`, `cargo fmt --check`
passes, and `scripts/models.sh` typechecks both Lean models. That is a
statement about the checks that ran, not a universal zero.

This is empirical, not only theoretical. Before Sprint 07, four bugs escaped
green gates: the M2A raw-stdout Nuclei bug, ten M2B audit findings (one medium
and nine low), the M2.5 stale `included` bug, and the Sprint 06 schema-v3
migration crash (`CREATE INDEX jobs_audit_idx` before `audit_id`). Sprint 07
added five defects that the unit suite alone did not catch until real
hardware/app/lab testing; all were fixed and locked before the final gate and
CI. Sprint 08 added two defects caught during development and before the final
gate: template and target validation trimmed trailing control characters
(`PORT="80\n"` was accepted until the variable validation test;
`127.0.0.1\n` was accepted by Hydra/Cameradar target validation), and the Hydra
IPv6 plan produced `ssh://[::1]:22` that its own `validate_job_args` rejected.
Both were fixed and locked with
`variable_values_are_validated_and_never_split_arguments`,
`plan_validates_the_target_and_builds_exact_args`, and the IPv6 assertion in
`plan_validates_single_credentials_and_service_url`. Sprint 09 added four
defects caught during development and the real-app proof before the final gate
and CI: the lazy Metasploit page lacked xterm/terminal CSS so the PTY rendered
blank; terminal output emitted before a React view subscribed was lost (fixed
with replay-once terminal buffering and `terminal-buffer.test.ts`); an instant
msfvenom job exited before `activePayloadRef` was set and left the payload
`running` (fixed by rechecking `listJobs` after setting the ref and re-verified
in the real app); and replay left the earlier session selected while the Lab
page still said there was no MSF lab profile/session store (fixed by selecting
the new replay session and correcting the copy). Sprint 10 added five defects
caught during development, the live Podman proofs and the real-app proof before
the final gate and CI: the local build cache reused the vulnerable
`ENV VARIANT` layer for the patched image without `--no-cache`; `php:8.4.26-apache`
could not bind port 80 under `--cap-drop ALL` (fixed with the container-netns
`net.ipv4.ip_unprivileged_port_start=0` sysctl and guard); rootless internal
networks with `--disable-dns` assign `10.42.<n>.1` to the first container and
have no gateway (fixed target guard and gateway-aware nft rules); switching
labs kept another lab's active session in the workbench (fixed with a page
filter and test); and subnet conflict retry only matched "already
exists/overlap/conflict", missing Podman's "already used" message (fixed with
`network_conflict_message` and a test). Sprint 11 added seven defects caught
during development, the real-app proof and proof review before the final gate
and CI: the basic KBP response salt width was initially treated as 7 bytes
instead of 9 (fixed and locked by the basic/extended round-trip test); WLoc
MAC normalization reused a colon-only parser and rejected hyphenated BSSIDs
(fixed with separator-tolerant 12-hex normalization); imported GeoMac pins
without a source were tagged `import` instead of deriving lookup/scan/cracked
from the category (fixed by `normalize_source(None, category)`); BLE name
sanitisation left a trailing space after removing a control character (fixed
by trimming after filtering); the main frontend chunk crossed Vite's 500 kB
warning after adding BLE/GeoMac wiring (fixed by lazy-loading ToolboxPage,
SettingsPage, CvePage and HomeAuditPage, main 469.95 kB); the BLE verification
history table allowed long reasons to overlap the Action column and push
"View evidence" off-screen (fixed with fixed table layout and a higher
specificity wrapping rule, re-verified in the final screenshot); and the first
simulator screenshot included the host adapter's real Bluetooth address
(redacted before commit). Sprint 12 added three defects caught during
development and the real-app proof before the final gate and CI: PipeWire
`pactl`/`pw-record` lost `XDG_RUNTIME_DIR` under the scrubbed command
environment and failed with `Connection refused` in the real app (fixed with
`capture_argv_with_env` passing only the resolved user runtime directory,
locked by `capture_with_env_passes_the_wire_runtime_directory_after_scrubbing`);
`parse_pactl_info_json` preferred `server_string` (socket path) over
`server_name` (`PulseAudio (on PipeWire 1.6.12)`), fixed and re-verified
live; and pairing address normalization passed a separator-stripped 12-digit
string to colon-only `mac_to_bytes`, fixed with direct hex parsing and locked
by `scoped_agent_only_confirms_the_lab_target_with_a_six_digit_passkey`.
Sprint 13 added three defects caught during the live Podman test, the real-app
proof and CI before the final green CI: the deserialization concept exploit
lacked `base64`/`pickle` imports and failed its live vulnerable run (fixed in
the content and re-run green); the fake-Podman catalog test assumed all 29
labs were visible on every host while the 2-CPU CI runner correctly hid heavy
labs (fixed to compare against `entry_from_manifest` for the actual host
budget); and a pre-existing BLE account-key test was probabilistic because it
used `AccountKey::generate()` with a wrong-key decrypt assertion that fails
1/128 of the time (fixed to a fixed account key in `6e09ac5`). The historical
total is now 33 recorded defects. All were fixed before the final gate/CI;
tests, guards and the proof lock them.

The 403 Rust and 230 frontend tests establish zero known failing checks at
this commit, not zero bugs for all inputs. A green gate is evidence, not a
proof.

### What can be guaranteed

- Budgets: Doctor cold <= 50 ms (measured 12.101-14.456 ms) and warm <= 5 ms
  (0.976-1.136 ms); terminal open <= 2 ms (0.597-0.729 ms); DB list <= 5 ms
  (0.155-0.271 ms); FTS <= 50 ms (3.184-3.258 ms); log tail <= 1 ms
  (0.051-0.091 ms); the direct WiFi helper self-check is a privileged
  boundary, not a latency budget.
- Startup in headless Sway software rendering: warm schema v11 133-153 ms
  window and 1186-1222 ms paint in the final pass (two warm passes
  133-178 ms / 1186-1402 ms); the fresh v4-to-v11 migration set measured
  175 ms/1206 ms on its first run, then 144 ms/1185 ms and 160 ms/1445 ms
  (an earlier loaded pass measured 319 ms/1483 ms first). The earlier
  Hyprland run measured 155-192 ms window and 618-682 ms paint; the
  first-content budget is a target for the reference Hyprland host, not
  headless software rendering.
- Home Audit synthetic `/24` scan stage: 2.028-2.553 s from the three
  completed persisted Safe/Intrusive/retest runs, well under the 10-minute
  budget; link-loss abort in 2.754 s with partial evidence kept. The audit
  code is unchanged from Sprint 06; no live audit was rerun in this proof.
- Sprint 13 lab proof (`docs/proof/sprint-13-lab-library.md`): 29 embedded
  labs validated; six new concept labs live-proven vulnerable/patched/
  isolation/reset on rootless Podman (50.56 s); capability gates hide heavy
  labs and leave user-supplied licensed media unpulled until acknowledged
  (`lab_media_acks`); `.crucible` package validation, Ed25519 signatures,
  signer pinning, unsigned policy, multi-lab selection, authoring edits and
  private 0600 installs tested; schema v10→v11 migration; real-app headless
  Sway proof with screenshots `m5b-lab-authoring.png`,
  `m5b-lab-user-media.png`, `m5b-lab-package-preview.png`,
  `m5b-settings-lab-packages.png` and `m5b-settings-unsigned-on.png`.
- WiFi real proof: isolated MT7612U session with `wlo1` route/gateway intact;
  monitor channel 6; injection probe passed in 9.055 s; 10 s capture stored
  private 0600 PCAP/CSV; MAC change/restore; clean stop restored
  NetworkManager, managed type and `wlo1`; kill -9 + relaunch recovered
  namespace/journal automatically; hwsim lab handshake verified and cracked
  to `cruciblelabpass` (`docs/proof/sprint-07-wifi.md`). Not rerun here.
- M4A, Sprint 09, Sprint 10, Sprint 11 and Sprint 12 real app proofs remain
  in `docs/proof/sprint-08-m4a.md`, `docs/proof/sprint-09-msf.md`,
  `docs/proof/sprint-10-lab.md`, `docs/proof/sprint-11-ble-geomac.md` and
  `docs/proof/sprint-12-ble-hfp.md`; not rerun here.
- Categorical security invariants listed above, with tests for template
  validation/confirmation/mode gates, exact Hydra/Cameradar/msfvenom argv,
  RTSP userinfo stripping, report redaction and private exclusive files,
  Metasploit content/wiring guards, private module/payload install, lab target
  guard/reset/replay, terminal event buffering, Sprint 10 lab
  content/wiring/isolation/limits/licence guards and live Podman proofs,
  Sprint 11 BLE content/wiring guards (single write gateway, no flooding,
  Safety Mode gates, simulator modes, no persistence), BLE parser/crypto/
  simulator/scope tests, GeoMac WLoc/import/export/redaction/private-file
  tests and `check_geomac_wiring`, Sprint 12 `check_hfp_wiring`, and Sprint 13
  `check_lab_package_wiring` plus the updated lab content/wiring/capability
  gate tests.
- Quality evidence: 403 Rust passed + 230 frontend = 633 passing tests
  (13 Rust ignored), Lean Safety mode, audit model (780-line differential) and
  WiFi model (336-line differential), twelve CVE entries, two Arsenal
  templates, four curated MSF presets plus two guided exercises, 29 lab
  content entries (228 files, 7,383 lines), two BLE content files (3,183 lines:
  25 keyed models and 2,878 catalog rows), thirteen variants x three fixtures,
  real Home Audit `/24` runs in `plan/sprint-05.md` and `plan/sprint-06.md`,
  real WiFi proof in `docs/proof/sprint-07-wifi.md`, M4A proof in
  `docs/proof/sprint-08-m4a.md`, Sprint 09 proof in
  `docs/proof/sprint-09-msf.md`, Sprint 10 proof in
  `docs/proof/sprint-10-lab.md`, Sprint 11 proof in
  `docs/proof/sprint-11-ble-geomac.md`, Sprint 12 proof in
  `docs/proof/sprint-12-ble-hfp.md`, Sprint 13 proof in
  `docs/proof/sprint-13-lab-library.md`, screenshots
  `docs/screenshots/m4a-arsenal.png`, `m4a-hydra.png`, `m4a-cameradar.png`,
  `m4a-reports.png`, `m4-msf-normal.png`, `m4-msf-modules.png`,
  `m4-msf-lab.png`, `m4b-lab-catalog.png`, `m4b-lab-image-review.png`,
  `m4b-lab-workbench.png`, `m4b-lab-replay.png`, `m4b-lab-shell.png`,
  `m5-ble-safe-simulator.png`, `m5-ble-gatt.png`, `m5-ble-lab-target.png`,
  `m5-ble-evidence.png`, `m5-geomac-map.png`, `m5-geomac-wloc-export.png`,
  `m5-settings-ble-privacy.png`, `m5-ble-hfp-diagnostics.png`,
  `m5-ble-hfp-failclosed.png`, `m5b-lab-authoring.png`,
  `m5b-lab-user-media.png`, `m5b-lab-package-preview.png`,
  `m5b-settings-lab-packages.png`, `m5b-settings-unsigned-on.png`, CI green,
  zero known gate warnings.
- Residual risk: Linux/WebKit/SQLite/NetworkManager/cfg80211/USB WiFi
  firmware/BlueZ 5.88/PipeWire 1.6.12/WirePlumber/`pactl`/`pw-record`/curl/
  external tools/root helper; rootless Podman/netavark/conmon/crun/pasta/
  rootlessport/nft and the pulled container images expand the TCB; local lab
  build recipes can invoke package managers/network fetches; the BLE model
  data, crypto crates (now including `ed25519-dalek` and its curve25519/
  fiat-crypto dependencies) and bundled map geometry expand the data/
  dependency base; Hydra, Cameradar, `msfconsole` and `msfvenom` absent on the
  reference host; no physical HFP headset or vulnerable/patched Fast Pair
  accessory was tested, so real SCO/audio capture and the real end-to-end
  pairing/account-key lab chain remain fixture/simulator proven while the
  scoped `Agent1` policy and cleanup are unit-tested and host diagnostics/
  fail-closed are app-proven; external HFP upload was not exercised against a
  live endpoint; Apple WLoc is undocumented and the live proof returned no
  location; Tier 1/2 CVE images beyond PHP2Shell start/cgroup containment,
  Shellshock digest pull and the six live-proven concept labs were not pulled
  or exercised live, and Spring4Shell/React2Shell/Shellshock/WebLogic/SambaCry/
  Heartbleed carry explicit `patchedRecipe` notes instead of published pinned
  patched images; TeamCity and WebLogic require user-supplied licensed media
  and were not started in the proof; raw msfconsole is unfiltered; full
  mutation report not completed (Tauri rebuild cost), Lean not installed in CI,
  real RF deauth/WPS and physical shared-adapter mode not rerun, full IEEE OUI
  database and token-bucket timing still pending. The Home Audit timing is
  from persisted synthetic events because the audit code is unchanged.

### Reproduce

```sh
scripts/bench.sh
scripts/bench-sprint2.sh
scripts/test.sh
npm run lint
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --all-features -- -D warnings
python3 scripts/guards.py
scripts/models.sh
npx tauri build --no-bundle
cargo test --manifest-path src-tauri/Cargo.toml --lib ble
cargo test --manifest-path src-tauri/Cargo.toml --lib geomac
cargo test --manifest-path src-tauri/Cargo.toml --lib ble::hfp
```

The benchmark scripts were run three times each sequentially (Doctor and
product tables); the floor commands were computed with a Python wrapper around
three runs of each command, sysfs median over 500 open/read/close cycles of
`/sys/class/net/wlo1/operstate`, and helper self-check over 30 direct spawns
with `{"verb":"self-check"}` on stdin. Startup was measured with
`/tmp/proof-startup-s8.sh` on a headless Sway output at 1920x1080. The
migration set copied `/tmp/s6-proof/state/data` (schema v4) to
`/tmp/opencode/proof-s13/state-migrate-2`; the first run migrated it to v11
(175 ms window, 1206 ms paint) and the next two measured 144 ms/1185 ms and
160 ms/1445 ms. The warm set `/tmp/opencode/proof-s13/state-warm` was copied
from `/tmp/opencode/proof-s12/state-warm` (schema v10), migrated once
unmeasured to v11, then measured (first pass under load 147-178 ms window and
1247-1402 ms paint, repeated final pass 133-153 ms window and 1186-1222 ms
paint). Rebuild the release with `npx tauri build --no-bundle` after the
release benchmark scripts and before measuring startup, because
`cargo test --release` overwrites `target/release/crucible` with a build that
points at `devUrl`. The Home Audit timing comes from the persisted events of
the synthetic `10.60.0.0/24` runs in `/tmp/s6-proof`; its fixtures are in
`scripts/audit_fixture.py`. WiFi timings and behavior come from
`docs/proof/sprint-07-wifi.md`; Sprint 10 live proofs and real-app details are
in `docs/proof/sprint-10-lab.md`; Sprint 11 live proofs, screenshots and
defects are in `docs/proof/sprint-11-ble-geomac.md`; Sprint 12 details are in
`docs/proof/sprint-12-ble-hfp.md`; Sprint 13 lab/package/capability details
are in `docs/proof/sprint-13-lab-library.md`.

## Proof run: product, Doctor and tests, after Sprint 14 (M6 packaging and release)

Date: 2026-12-17. Code at `08dab92` (Sprint 14 feature commit `5ee8b11`,
desktop window-class fix `e07d4bd`, dynamic i18n/test-patience fix `e546664`,
proof record `b73e299` and CI record `08dab92`). The measurements were taken on
the clean working tree at `08dab92` after `scripts/test.sh` and CI were green.
CI runs 50142695202 (`b73e299`) and 50143706806 (`08dab92`) are green in 4m30s
and 5m38s; CI run 50152368853 is green in 6m0s on proof commit `462a4f2`; the
Sprint 14 proof is in `docs/proof/sprint-14-packaging.md`. This section
supersedes the post-Sprint-13 numbers above. No product code changed for the
measurements.

Environment: the same Arch/Omarchy reference host with rootless Podman 6.2.1,
BlueZ 5.88 (`hci0`), PipeWire 1.6.12, WirePlumber, `pactl`
(17.0-134-g77d25), `pw-record`, curl 8.23.0, rustc/cargo 1.100.0, Node
v26.14.0 and npm 11.21.3. No Tier 2 image was pulled during Sprint 14 and no
real device, headset or Fast Pair accessory was contacted. Startup used the
release binary built with `npx tauri build --no-bundle` in 169,790 ms
(2m49.790s, zero warning/error lines, 14,019,304 bytes, SHA-256
`d9aee58d48e52e4ed3d24ea49e7087ed256c98c8358da494e411d97b66bb5882`) in a
headless Sway output at 1920x1080 with software rendering. Window mapping was
polled with `swaymsg`; the first painted frame used `grim` and `identify`.
Benchmarks are warm release-mode tests; ranges are three runs unless stated.
The release helper was 2,977,768 bytes at
`src-tauri/target/release/crucible-helper`, SHA-256
`d7c47197d7a4c4525dd0b8ac804a0f6e378a1dde1a38b9e3eb74afaca0613c00`; the
installed root helper at `/usr/lib/crucible/crucible-helper` remained the
manually installed older Sprint 07 binary (the clean-install proof in Sprint 14
installed into a clean rootfs, not the host `/usr`). The `sudo` timestamp was
expired: `sudo -n true` failed closed (status 1, password required) in 8 ms
warm (25 ms on the first cold run), and the direct helper self-check was
measured as the user with the JSON request on stdin (30-spawn median 0.951 ms,
0.852-1.301 ms per spawn; status 0) instead of through sudo.

Startup used fresh data sets under `/tmp/opencode/proof-p14`. The migration
set `state-migrate-fresh` copied the Sprint 06 schema-v4 `/tmp/s6-proof/state`
source; its first run migrated it to schema v11 (164 ms window, 1319 ms paint)
and the next two measured 197 ms/1339 ms and 162 ms/1277 ms (overall 162-197 ms
window, 1277-1339 ms paint), and `PRAGMA user_version` was verified as 11.
An initial attempt with the older `/tmp/proof-startup-s8.sh` no-delay polling
loop missed the first window mapping (`mapped=none`); a new driver that waits
for Sway readiness and polls up to 1000 times at 5 ms/10 ms intervals measured
the values above. The warm set `state-warm-fresh` copied
`/tmp/opencode/proof-s13/state-warm` (schema v11); one unmeasured pass measured
138-156 ms window and 1275-1291 ms paint, then two measured passes measured
138-176 ms window and 1241-1349 ms paint; the final pass measured 139-155 ms
window and 1269-1283 ms paint (146 ms/1283 ms, 155 ms/1270 ms, 139 ms/1269 ms).
The Home Audit timing is from the persisted synthetic `10.60.0.0/24` events in
`/tmp/s6-proof` because the audit code did not change in Sprint 07 through 14:
the three completed scans have `scan_started` to `scan_completed` durations
2547 ms, 2553 ms and 2028 ms (range 2.028-2.553 s), and the link-loss audit
has `scan_started` to `link_lost` 2754 ms. WiFi injection and capture values
are unchanged from the Sprint 07 real MT7612U proof in
`docs/proof/sprint-07-wifi.md`. The release build must be rebuilt with
`npx tauri build --no-bundle` after the release benchmark scripts and before
measuring startup: `cargo test --release` overwrites `target/release/crucible`
with a build that points at `devUrl` (`localhost:1420`) instead of the bundled
frontend.

### Product

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| first window mapped | 138-176 ms warm (final pass 139-155 ms); v4-to-v11 migration 162-197 ms (first 164 ms) | 1.38-1.76 ms / 1.39-1.55 ms; 1.62-1.97 ms | WebKit/GTK window creation; migration set includes v4 to v11 |
| first painted frame | 1241-1349 ms warm (final pass 1269-1283 ms); migration 1277-1339 ms (first 1319 ms) | 12.41-13.49 ms / 12.69-12.83 ms; 12.77-13.39 ms | WebKit layout, paint and compositing |
| terminal open + close | 0.725-0.808 ms (runs 0.768, 0.725, 0.808) | 7.25-8.08 us | fork/exec + PTY allocation |
| `list_jobs` (10k jobs, 50 rows) | 0.158-0.159 ms (runs 0.159, 0.158, 0.159) | 1.58-1.59 us | one indexed SQLite query + mutex |
| FTS search (10k documents) | 3.284-3.421 ms (runs 3.306, 3.284, 3.421) | 32.84-34.21 us | FTS tokenizer + query + mutex |
| job log tail (8 MB, 100 lines) | 0.053-0.070 ms (runs 0.053, 0.070, 0.058) | 0.53-0.70 us | 64 KiB window open/seek/read/close |
| same 8 MB, full read | 3.277-3.855 ms (runs 3.277, 3.855, 3.737) | 32.77-38.55 us | linear read of the whole file |
| Home Audit scan stage (synthetic /24, persisted events) | 2028-2553 ms | 20.28-25.53 ms | three concurrent 1.5 s discovery windows + probes |
| `crucible-helper self-check` (direct user run) | 30-spawn median 0.951 ms (0.852-1.301 ms per spawn), status 0 | 9.51 us | process spawn + exec |
| `sudo -n true` (timestamp expired) | 8 ms warm (25 ms first), status 1 | 0.08 ms | sudo/polkit path + process spawn |
| WiFi injection probe on MT7612U (unchanged) | 9.055 s | 90.55 ms | bounded 30-try probe runtime |
| WiFi capture (unchanged) | 10 s requested | 100 ms | deliberate bounded observation window |

The window target is below the cost of creating and painting a WebKit window
before the first Crucible frame. The paint target is roughly one hundredth of
the measured frame. The terminal target is 7.25-8.08 us, below one
`/usr/bin/true` spawn (1 ms; one nmap version query costs 4 ms and one
`ip -4 route show` 1-5 ms) and one helper spawn (0.951 ms median); the DB list
target (1.58-1.59 us) is below one sysfs open/read/close (median 10.3-10.7 us,
9.655-59.612 us extremes); the FTS target (32.84-34.21 us) is below a simple
indexed SQLite list query (158-159 us); the log-tail target (0.53-0.70 us) is
below one open/seek/read/close sequence.

At 8 MB the fixed-window tail is 55.1-64.4x faster than reading the whole
file across paired runs (3.277/0.053 = 61.8x, 3.855/0.070 = 55.1x,
3.737/0.058 = 64.4x); using run extremes the ratio is 46.8-72.7x (max full
read / min tail = 3.855/0.053 = 72.7x; min full read / max tail =
3.277/0.070 = 46.8x). Even the extreme outlier ratio stays below 100x, and the
paired runs are 55-64x; the ratio grows with file size, but that is an
implementation comparison, not 100x faster than the current tail itself.

The Home Audit scan contains three concurrent 1500 ms discovery windows
(mDNS, SSDP and ONVIF), already 59-74 times the 100x target before Nmap, HTTP,
TLS, RTSP or ONVIF probes. The real injection probe and a requested 10 s
capture have their own deliberate runtime; their 100x targets are below tool
startup and the observation-window semantics. The direct helper self-check
target of 9.51 us is below a single `/usr/bin/true` spawn (1 ms) and the
helper self-check itself (0.951 ms median); the sudo-invoked path is a
privileged boundary, not a latency budget.

### Doctor

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| `doctor.build_report` cold | 12.093-18.533 ms (runs 18.533, 12.309, 12.093) | 120.93-185.33 us | version probes for installed tools + adapter/sysfs + setup checks |
| `doctor.build_report` warm | 2.778-3.484 ms (runs 3.484, 2.778, 2.904) | 27.78-34.84 us | adapter/sysfs collection + polkit agent `/proc` scan + policy/sudoers metadata + version cache |
| `tools.detect_all` cold | 10.572-12.439 ms (runs 12.439, 11.107, 10.572) | 105.72-124.39 us | process spawn per installed tool |
| `tools.detect_all` warm | 0.069-0.082 ms (runs 0.082, 0.080, 0.069) | 0.69-0.82 us | in-memory cache lookup |
| `adapters.collect` | 0.998-1.398 ms (runs 1.398, 0.998, 1.128) | 9.98-13.98 us | directory + sysfs reads |
| `settings.get` median | 0.0001 ms | 1 ns | function call + mutex |
| one `/usr/bin/true` spawn | 1 ms (all three runs) | 10 us | kernel fork/exec |
| one `nmap --version` | 4 ms (all three runs) | 40 us | external binary startup |
| one sysfs open/read/close | median 10.3-10.7 us (10.496; repeats 10.622, 10.735, 10.321; 9.655-59.612 us) | 0.103-0.107 us | kernel + filesystem |
| one `ip -4 route show` query | 1-5 ms (runs 5, 1, 1) | 10-50 us | external binary startup |
| one `sudo -n true` | 8 ms warm (25 ms first), status 1 | 0.08 ms | sudo/polkit path + process spawn |
| `crucible-helper self-check` (direct user run) | 30-spawn median 0.951 ms (0.852-1.301 ms) | 9.51 us | process spawn + exec |

Cold Doctor cannot reach 120.93-185.33 us because one `/usr/bin/true` costs
1 ms (5-8 times the whole target), one `nmap --version` costs 4 ms and the
installed-tool probes themselves run in that cold path. Cold tool detection
cannot either, for the same spawn floor. Warm Doctor cannot reach
27.78-34.84 us because `adapters.collect` alone costs 0.998-1.398 ms and the
warm cache only removes the version probes, not adapter/sysfs collection;
Sprint 14 also added the read-only polkit-policy stat, `/proc` polkit-agent
scan and sudoers readability check to Doctor, which raised warm Doctor from
about 1 ms to 2.8-3.5 ms while remaining inside the 5 ms warm budget.
`settings.get` is already a lock and clone; a 1 ns path is below the cost of
the mutex and function call. Audit scope also starts trusted `ip` processes;
one query is 1-5 ms, already above the Home Audit scan target before any
network probe.

Removing the external probes, adapter evidence, setup checks or root helper
boundary would make the Doctor faster and useless. The fixed floor is the
evidence itself.

### Tests

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| full `scripts/test.sh` gate (warm) | 18980-28296 ms across five consecutive runs (19120, 25928, 28296, 18980, 23351) | 189.80-282.96 ms | guards + license/package audits + lint + build + compile + Lean models |
| release build (`npx tauri build --no-bundle`) | 169790 ms | 1697.90 ms | rustc/link + WebKit release build |
| `guards.py` alone | 877-1016 ms (runs 1016, 877, 899) | 8.77-10.16 ms | Python startup + file scan + pack/Arsenal/MSF/lab/BLE/HFP/GeoMac/packaging/i18n guards |
| `license_audit.py` | 208-232 ms (runs 232, 210, 208) | 2.08-2.32 ms | cargo metadata + SPDX/notices/license checks |
| `package_audit.py` | 39-57 ms (runs 57, 39, 42) | 0.39-0.57 ms | XML/desktop/icon/PKGBUILD checks |
| `npm run lint` | 2884-3005 ms (runs 2953, 2884, 3005) | 28.84-30.05 ms | Node startup + ESLint |
| `npm run build` | 4427-4596 ms (runs 4427, 4596, 4444) | 44.27-45.96 ms | Node startup + Vite/TypeScript |
| Rust test run (`cargo test`) | 6941-7462 ms (runs 7462, 6975, 6941) | 69.41-74.62 ms | cargo + 407 Rust tests + Lean differentials |
| `scripts/models.sh` | 1666-1889 ms (runs 1889, 1743, 1666) | 16.66-18.89 ms | Lean typecheck of two models |
| `cargo fmt --check` | 441-474 ms (runs 474, 452, 441) | 4.41-4.74 ms | rustfmt process |
| `cargo clippy -D warnings` | 165-200 ms (runs 200, 170, 165) | 1.65-2.00 ms | cargo + rustc |
| one `python3 -c pass` | 12-15 ms (runs 15, 13, 12) | 0.12-0.15 ms | Python startup |
| one `node -e 0` | 18-24 ms (runs 23, 24, 18) | 0.18-0.24 ms | Node startup |
| one `cargo --version` | 7-11 ms (runs 11, 9, 7) | 0.07-0.11 ms | cargo startup |

The gate now runs **642 passing tests** (407 Rust passed + 235 frontend; 13
Rust tests are ignored manual benchmarks or environment-specific checks).
At the 100x target of 189.80-282.96 ms, each test would have 294.7-440.7 us
including guards, audits, lint, build, compilation and both Lean models; the
current run is about 29.6-44.1 ms per test. `cargo fmt --check` alone takes
441-474 ms, 1.6-2.5 times the entire gate target; `guards.py` alone takes
877-1016 ms (3.1-5.4x); `scripts/models.sh` takes 1.666-1.889 s (5.9-10.0x);
`npm run lint` takes 2.884-3.005 s (10.2-15.9x); `npm run build` takes
4.427-4.596 s (15.6-24.3x); the Rust test run takes 6.941-7.462 s
(24.5-39.4x). Even making every test free would leave the gate above its 100x
target. The release build target of 1697.90 ms is about one hundredth of the
measured 169.8 s rustc/link/WebKit build.

### Why 100x faster is impossible, formally

Amdahl's law: if a fraction of a workload has a fixed cost `F`, the optimized
time cannot be below `F`. If the current time is `T`, 100x faster requires
`T/100 >= F`, or `F <= T/100`. In the tables above the fixed floor is already
above `T/100` on the dominant paths of all three layers:

- **Product:** WebKit window creation and paint (1.38-1.76 ms / 12.41-13.49 ms
  targets vs 138-176 ms / 1241-1349 ms warm actual; migration first 164 ms /
  1319 ms), fork/exec + PTY (7.25-8.08 us target vs 0.725-0.808 ms), the
  SQLite/FTS prepare/step and mutexes (1.58-1.59 us and 32.84-34.21 us targets
  vs 0.158-0.159 ms and 3.284-3.421 ms), the log-tail syscall (0.53-0.70 us
  target), the Home Audit's three 1.5 s discovery windows (20.28-25.53 ms
  target), helper process boundary (9.51 us target vs 0.951 ms median direct,
  8 ms sudo warm), the real injection probe (9.055 s vs 90.55 ms target) and
  the 10 s capture window (vs 100 ms target).
- **Doctor:** external `--version` processes for installed tools, adapter
  sysfs reads (0.998-1.398 ms), the mutex/function-call floor of settings,
  trusted `ip` queries for audit scope, the Sprint 14 read-only polkit/sudoers
  setup checks and sudo/helper startup.
- **Tests:** rustfmt, clippy, Python startup, Node startup, cargo, the compiler,
  release linking and two Lean model typechecks. These run once per gate
  regardless of test count.

Only paths whose fixed floor is negligible can beat 100x. The only such
observed comparison remains the fixed-window log tail relative to a full-file
read (55.1-64.4x across paired runs at 8 MB, 46.8-72.7x using run extremes,
growing with file size), which is an alternative implementation, not 100x
faster than the current tail. The release build target is 1697.90 ms while the
actual toolchain/link step is 169.790 s, and the gate target is smaller than
`cargo fmt --check` alone (441-474 ms) for its whole range. A micro operation
could be rewritten in theory, but the product, Doctor and gate are dominated
by floors outside the rewritten code.

### Why "100x safer" is not a statement

Security is a partial order over threats and properties, not a ratio scale. The
trusted computing base includes Linux, 300 normal Rust packages (467 packages
in `Cargo.lock` including build and dev dependencies), 144 dynamic system
libraries for the app (5 for the helper) including WebKitGTK, JavaScriptCore,
GTK, GLib, libsoup, libc, Wayland/X11, SQLite, Rust std, the root-owned
`crucible-helper` binary, Linux network namespaces, cfg80211/mac80211 and the
MT7612U driver/firmware, NetworkManager, sudo/pkexec, external tools including
Nmap, `ip`, `iw`, `rfkill`, `nmcli`, `ethtool`, `openssl`, `airodump-ng`,
`aireplay-ng`, `aircrack-ng` and `curl` 8.23.0, `pactl`/`pw-record`/PipeWire
1.6.12/WirePlumber, and rootless Podman 6.2.1 with its container stack
(netavark, conmon, crun, pasta, rootlessport, nftables) plus the pinned lab
images pulled for earlier proofs (`python:3.12-alpine`, `gcc:14-bookworm`,
`php:8.4.26-apache`, `vulhub/bash:4.3.0-with-httpd`). BlueZ 5.88 /
bluetoothd / D-Bus and `bluer` are in the BLE runtime path; the scoped
`org.bluez.Agent1` pairing path and HFP PipeWire/BlueZ audio capture are part
of that base. The BLE model metadata and keys come from the bundled KU Leuven
WhisperPair artifact (CC BY 4.0) and the GeoMac outline from bundled Natural
Earth data. Hydra, Cameradar, `msfconsole` and `msfvenom` are registered
optional tools and are absent on the reference host. The `.crucible`
package parser/installer and authoring path (zip caps, checksum and Ed25519
verification, signer-key pinning, unsigned policy gating, private `create_new`
installs, no execution/upload/auto-start), the local author signing key
(`data/crucible/lab/signing.key`, private 0600), the user-supplied-media
approval gate (`lab_media_acks`, never-pull/redistribute policy) and
`ed25519-dalek` with its curve25519/fiat-crypto crates remain. Lab content is
29 labs, 228 files and 7,383 lines (including 12 Tier 2 CVE entries whose
images are referenced only by pinned digest or documented as user-supplied
media; no proprietary image is bundled).

Sprint 14 adds the release/package surface: the `packaging/arch/PKGBUILD`,
`scripts/package-arch.sh` and its `artifacts/` source archive with injected
SHA-256, the `makepkg`/fakeroot/pacman/strip build-and-install toolchain used
for the package proof, the desktop entry and generated hicolor icons, AppStream
metadata, the polkit policy XML for `pkexec /usr/lib/crucible/crucible-helper`,
the optional helper-only sudoers example and `/dev/rfkill` uaccess udev
example (both never installed by default), the dynamic `en`/`pt-PT` UI catalog
chunks, `scripts/license_audit.py` and `scripts/package_audit.py`, and the
new read-only Doctor setup checks (polkit policy file stat, `/proc` polkit
agent scan, sudoers file readability). The package counts remain **300 normal
Rust packages / 467 lock packages**; no new Rust or frontend runtime
dependency was added. The new trusted surfaces are packaging scripts, XML/
desktop metadata, release tooling, i18n chunk loading and privilege-setup
discovery; they are not a monotone safety improvement. The app's own code is
now **55,815 Rust lines** and **31,453 TypeScript/TSX frontend lines (38,544
including 7,091 CSS)**; Sprint 14 added 280 Rust lines and 2,039 TS/TSX lines
with 519 TS/TSX deletions (net +278 Rust, +1,520 frontend) in the diff from
`5eb0d03` to `08dab92` and kept 2 bundled BLE content files (3,183 lines:
25 keyed models and 2,878 catalog rows). None of these third-party components
is verified by this repository.

A 100x risk reduction would require a complete threat model and a verified
trusted computing base, and it would still fail against an adversary who
chooses a new strategy. A change that removes one class of root-code or
network-abuse risk can be worth everything in one threat model and nothing in
another; counting findings can be gamed by renaming them. The app intentionally
executes network tools, moves radios, talks to LAN devices, runs disposable
containers, records local audio at explicit user action, sends an explicit WLoc
request to Apple and an explicit user-confirmed HFP upload at privacy C, and
imports `.crucible` packages and can start user-supplied licensed lab images;
removing that capability would make it safer and useless.

What is provable is categorical: no generic root runner, no shell, strict CSP,
argv-only execution, no `unsafe`, private 0600/0700 settings/logs/journal/
captures, bounded output/requests/timeouts/captures, helper UID drop and
capability bounding, wiphy-only namespace move, target-only rfkill, regulatory
watchdog/restore, no global `pkill`/`airmon-ng check kill`, shared-adapter
explicit opt-in and transient monitor cleanup, capability matrix hiding
unproven actions, Destructive gate for deauth/WPS, bounded targeted deauth
with broadcast off by default, WPS/PIN redaction, masked adapter MACs in UI,
URL userinfo rejection, process-tree termination, one Safety Mode boundary,
audit level ceiling, destructive home-audit content refused, per-device
intrusive opt-in gated in Rust and Lean, one scope guard that rejects
public/CGNAT/link-local/VPN/loopback/wide targets, gateway containment,
one-attestation scope declaration, off-link ONVIF/UPnP target rejection, XML
entity/XXE rejection, no redirects or body storage in CVE checks,
in-scope-only probes, link-loss cancellation with no auto-resume, search that
never indexes MAC/OUI/serial, share-report redaction at build time, and
migrations that preserve v3/v4/v5/v6/v7/v8/v9/v10 rows. Sprint 08 adds:
Arsenal variables are typed and substituted into one argv element, a template
run requires explicit confirmation and a live Safety Mode check, Hydra/
Cameradar jobs must match Crucible's exact argv shape in `run_job`, RTSP
userinfo is stripped, and the project report removes handshake passphrases/
SSIDs/BSSIDs and secret argv values when redacted while files use `create_new`
0600. Sprint 09 adds: Metasploit content is schema-validated and
embedding-guarded; `msf.rs` has no Safety Mode gate and carries an explicit
no-filter/never-run user module warning; raw console uses the resolved binary
with fixed empty argv and a scrubbed environment; module/session calls use
fixed `-q -x` strings and bounded output; user module archives reject
traversal, symlinks and oversize/duplicate/non-`.rb` entries and install
private 0600 files without running them; msfvenom exact argv and payload/
format/host/port allowlists are validated in `run_job` and output is
restricted to the private `payloads` directory; lab sessions refuse public
IPs, host interfaces and mismatched ports before storing a row, reset clears
target state only, replay keeps the earlier transcript/code and gets a new run
id; schema v7 migrates v6 without losing rows; terminal output is buffered
replay-once so fast sessions do not lose data. Sprint 10 adds: lab content is
schema-validated and embedding-guarded; lab networks are `--internal
--disable-dns` with loopback-only published ports; targets run with
`--cap-drop ALL`, `no-new-privileges`, equal memory/swap, CPU/PID/nofile/tmpfs/
runtime limits, no host mounts/devices, a container-netns low-port sysctl and
an inspect guard; rootless-netns nft rules drop link-local egress and any
discovered gateway; the target guard rejects public IPs, host interfaces/IPs,
the default gateway, loopback and out-of-subnet targets; images are digest-pinned
and `--pull=never`, with explicit confirmed digest approval for pulls; local
builds run in a private 0600 scratch context with `--no-cache --pull=never`;
exploit scripts carry an env token/CIDR guard and run only in an ephemeral
attacker container on the lab network; reset removes containers/network/
volumes/ports/nft and replay preserves the old record/transcript with a new
run id; orphan cleanup is label-scoped; Safety Mode has no gate in
`lab.rs`/`lab_content.rs`; lab content guard rejects CC BY-NC-SA and missing
warnings/tests/pins; the embedded target shell is fixed-argv `podman exec -it`
with a bounded transcript. Sprint 11 adds: BLE scans only on an explicit
action, Fast Pair is the default filter and all-BLE requires privacy
acknowledgement, advertisement history dedupes by payload hash/4 dBm bucket
with 24 h retention and purge, addresses are masked in UI/evidence/exports,
malformed Fast Pair payloads are data not panics, the model database is
embedded/licence-checked/on-curve and missing keys fail closed before connect,
write-ACK-only and pairing-mode advertisements are never Vulnerable, KBP
requests are verified for address/salt and responses decrypted/validated by
type/address, `guarded_write` with `LabScope` is the single write gateway
(verify scope forbids passkey/account key/Pair), the lab chain requires
Destructive and one named 10-minute lab target cleared/cancelled on Safety
Mode drop, no flood API exists, one account-key write is allowed, account/
session keys are zeroized and never stored/logged/exported, simulator modes
are loopback-only and discard validated keys, GeoMac pins/imports validate
every row before insert with dedupe/caps, WLoc uses fixed-argv HTTPS curl with
a private 0600 request file and explicit single-BSSID action (no pin on miss),
exports escape XML/CSV and guard formula prefixes, mask BSSIDs by default with
explicit opt-in, and write private 0600 `create_new` files without upload;
schema v9 migrates v8 without losing rows. Sprint 12 adds: BLE privacy levels
A/B/C persist only the policy and keep account/session keys never persisted/
logged/exported/uploaded at every level; HFP diagnostics use fixed-argv
`pactl -f json` with a scrubbed environment plus only the resolved user
runtime directory; capture requires Destructive Safety Mode, a privacy-scope-
checked target (lab-only at A/B, explicit normal devices at C), and a verified
`bluez5` `Audio/Source` `bluez_input.*` node matching the target address with
HFP profile/codec, refusing host microphones and other devices; capture uses
fixed-argv `pw-record` mono s16, 1-60 s and 4 MiB caps, private 0600
`create_new` temp/final files, WAV finalization, silence rejection, SHA-256
metadata, delete on stop unless explicitly kept, explicit delete, AES-256-CTR
+ HMAC-SHA256 authenticated `.cruhfp` recordings at B/C with a separate private
0600 local recording key, Safety Mode drop and privacy-level change
cancellation, and schema v10 `ble_hfp_recordings` with no account/session/key
columns migrating v9; upload requires privacy C, Destructive mode, explicit
per-run confirmation and a validated HTTPS endpoint with fixed curl
`--proto =https`, TLS 1.2, timeout and file cap, with temp upload files always
removed and upload status audited; real BlueZ pairing registers a never-default
scoped `Agent1`, explicitly denies pin/passkey/authorization/service requests,
validates the target address and six-digit passkey, refuses already-paired
devices, and aborts/unregisters on rejection or disconnect. Sprint 13 adds: 29
embedded labs are schema-validated and file-embeddable with original guarded
exploits and per-variant pinned bases/images; wrong-architecture, low-CPU and
low-memory hosts hide heavy or incompatible labs (GitLab hidden at the 8 GB
budget test); user-supplied proprietary media must be non-redistributable with
a licence notice, has no pull plan, `pull_image` refuses it, and `lab_start`
refuses until the notice SHA-256 is acknowledged in `lab_media_acks`;
`.crucible` packages are zip containers capped at 32 MiB / 512 entries / 2 MiB
per entry / 16 MiB expanded, reject absolute/`..`/backslash/control names,
symlinks, duplicates, extra or missing files, verify complete SHA-256 checksums
and Ed25519 signatures over `checksums.sha256`, require a pinned signer key per
author or explicit pin, require global unsigned policy or one-time trust for
unsigned packages, install only selected labs with private 0600 `create_new`
files, never execute, upload or auto-start, and reject already-bundled ids;
authoring validates the whole lab in memory before writing and stores the local
Ed25519 signing key private 0600; schema v11 adds `lab_packages`,
`lab_trusted_keys` and `lab_media_acks` and migrates v10 without losing rows.
Sprint 14 adds: the Arch package installs the binary, root-owned 0755 helper,
desktop entry, icons, AppStream metadata, polkit policy and optional examples
under `/usr/share/crucible/`; `scripts/package-arch.sh` refuses a dirty tree,
archives tracked source, injects the SHA-256 into the staged PKGBUILD and never
calls sudo; `package_audit.py` and `check_packaging` verify modes, ownership,
XML/desktop scopes and docs; the optional sudoers example is never installed
into `/etc/sudoers.d` and permits only `NOPASSWD` on the exact helper path; the
optional udev rule is never installed into an active udev directory and only
grants `uaccess` for `rfkill`; `Language` defaults to English for old settings,
accepts only `en`/`pt-PT` and catalogs keep identical keys/placeholders;
`vitest.config.ts` has one shared 30 s test timeout and `test.sh` fails on Vite
warnings; `/proc` polkit-agent detection and policy/sudoers checks are
read-only and report `null` when unreadable. Those are invariants with tests,
not a multiplier.

### Why zero bugs, zero errors and zero warnings cannot be proven

Rice's theorem: every non-trivial semantic property of partial computable
functions is undecidable. "This program is correct for all inputs" is
non-trivial; program equivalence is undecidable. A finite suite samples inputs.
The compiler, kernel, WebKit, hardware, firmware, BlueZ, PipeWire, curl,
container runtime, cryptography crates, packaging tools and external tools are
additional assumptions. "Zero errors" for all runtime inputs and "zero
warnings" for all future compilers and linters cannot be proven either; even
compiler diagnostics are finite checks against one toolchain and one set of
flags.

At this commit the gate has **zero known failing checks and zero known
compiler/lint/build warnings**: `scripts/test.sh` is green (five consecutive
runs in this proof), release build has no warnings, Vite build has no chunk
warning (main 482.82 kB; dynamic en 26.33 kB and pt-PT 29.88 kB chunks),
clippy runs with `-D warnings`, ESLint with `--max-warnings 0`,
`cargo fmt --check` passes, and `scripts/models.sh` typechecks both Lean
models. That is a statement about the checks that ran, not a universal zero.

This is empirical, not only theoretical. Before Sprint 07, four bugs escaped
green gates: the M2A raw-stdout Nuclei bug, ten M2B audit findings (one medium
and nine low), the M2.5 stale `included` bug, and the Sprint 06 schema-v3
migration crash (`CREATE INDEX jobs_audit_idx` before `audit_id`). Sprint 07
added five defects that the unit suite alone did not catch until real
hardware/app/lab testing; all were fixed and locked before the final gate and
CI. Sprint 08 added two defects caught during development and before the final
gate: template and target validation trimmed trailing control characters
(`PORT="80\n"` was accepted until the variable validation test;
`127.0.0.1\n` was accepted by Hydra/Cameradar target validation), and the Hydra
IPv6 plan produced `ssh://[::1]:22` that its own `validate_job_args` rejected.
Both were fixed and locked with `variable_values_are_validated_and_never_split_arguments`,
`plan_validates_the_target_and_builds_exact_args`, and the IPv6 assertion in
`plan_validates_single_credentials_and_service_url`. Sprint 09 added four
defects caught during development and the real-app proof before the final gate
and CI: the lazy Metasploit page lacked xterm/terminal CSS so the PTY rendered
blank; terminal output emitted before a React view subscribed was lost (fixed
with replay-once terminal buffering and `terminal-buffer.test.ts`); an instant
msfvenom job exited before `activePayloadRef` was set and left the payload
`running` (fixed by rechecking `listJobs` after setting the ref and re-verified
in the real app); and replay left the earlier session selected while the Lab
page still said there was no MSF lab profile/session store (fixed by selecting
the new replay session and correcting the copy). Sprint 10 added five defects
caught during development, the live Podman proofs and the real-app proof before
the final gate and CI: the local build cache reused the vulnerable `ENV
VARIANT` layer for the patched image without `--no-cache`;
`php:8.4.26-apache` could not bind port 80 under `--cap-drop ALL` (fixed with
the container-netns `net.ipv4.ip_unprivileged_port_start=0` sysctl and guard);
rootless internal networks with `--disable-dns` assign `10.42.<n>.1` to the
first container and have no gateway (fixed target guard and gateway-aware nft
rules); switching labs kept another lab's active session in the workbench
(fixed with a page filter and test); and subnet conflict retry only matched
"already exists/overlap/conflict", missing Podman's "already used" message
(fixed with `network_conflict_message` and a test). Sprint 11 added seven
defects caught during development, the real-app proof and proof review before
the final gate and CI: the basic KBP response salt width was initially treated
as 7 bytes instead of 9 (fixed and locked by the basic/extended round-trip
test); WLoc MAC normalization reused a colon-only parser and rejected
hyphenated BSSIDs (fixed with separator-tolerant 12-hex normalization);
imported GeoMac pins without a source were tagged `import` instead of deriving
lookup/scan/cracked from the category (fixed by
`normalize_source(None, category)`); BLE name sanitisation left a trailing
space after removing a control character (fixed by trimming after filtering);
the main frontend chunk crossed Vite's 500 kB warning after adding BLE/GeoMac
wiring (fixed by lazy-loading ToolboxPage, SettingsPage, CvePage and
HomeAuditPage, main 469.95 kB); the BLE verification history table allowed
long reasons to overlap the Action column and push "View evidence" off-screen
(fixed with fixed table layout and a higher specificity wrapping rule,
re-verified in the final screenshot); and the first simulator screenshot
included the host adapter's real Bluetooth address (redacted before commit).
Sprint 12 added three defects caught during development and the real-app proof
before the final gate and CI: PipeWire `pactl`/`pw-record` lost
`XDG_RUNTIME_DIR` under the scrubbed command environment and failed with
`Connection refused` in the real app (fixed with `capture_argv_with_env`
passing only the resolved user runtime directory, locked by
`capture_with_env_passes_the_wire_runtime_directory_after_scrubbing`);
`parse_pactl_info_json` preferred `server_string` (socket path) over
`server_name` (`PulseAudio (on PipeWire 1.6.12)`), fixed and re-verified live;
and pairing address normalization passed a separator-stripped 12-digit string
to colon-only `mac_to_bytes`, fixed with direct hex parsing and locked by
`scoped_agent_only_confirms_the_lab_target_with_a_six_digit_passkey`. Sprint 13
added three defects caught during the live Podman test, the real-app proof and
CI before the final green CI: the deserialization concept exploit lacked
`base64`/`pickle` imports and failed its live vulnerable run (fixed in the
content and re-run green); the fake-Podman catalog test assumed all 29 labs
were visible on every host while the 2-CPU CI runner correctly hid heavy labs
(fixed to compare against `entry_from_manifest` for the actual host budget);
and a pre-existing BLE account-key test was probabilistic because it used
`AccountKey::generate()` with a wrong-key decrypt assertion that fails 1/128
of the time (fixed to a fixed account key in `6e09ac5`). Sprint 14 added five
defects caught during the package build, gate and proof before the final CI:
makepkg's system LTO/debug options caused undefined `sqlite3_*` symbols
against the Rust bundled SQLite archive (fixed with `options=(!lto !debug)`
and required by package audit/guard); `scripts/package-arch.sh` wrote packages
into the Vite `dist/` directory and broke the frontend build with
EACCES/emptyDir (moved to `artifacts/` with a guard); the desktop entry used
`StartupWMClass=com.santolass.crucible` while the real Sway window reported
`app_id=crucible` (aligned and guarded); two jsdom tests exceeded the default
5 s timeout under cold parallel clean-checkout compilation (added shared 30 s
timeouts and `check_test_patience`); and the main Vite chunk reached
538.40 kB (>500 kB warning) after importing both i18n catalogs (dynamic
catalog chunks, main 482.82 kB, `test.sh` fails on Vite warnings). The
historical total is now **38 recorded defects**. All were fixed before the
final gate/CI; tests, guards and the proof lock them.

The 407 Rust and 235 frontend tests establish zero known failing checks at
this commit, not zero bugs for all inputs. A green gate is evidence, not a
proof.

### What can be guaranteed

- Budgets: Doctor cold <= 50 ms (measured 12.093-18.533 ms) and warm <= 5 ms
  (2.778-3.484 ms, including the Sprint 14 setup checks); terminal open <= 2 ms
  (0.725-0.808 ms); DB list <= 5 ms (0.158-0.159 ms); FTS <= 50 ms
  (3.284-3.421 ms); log tail <= 1 ms (0.053-0.070 ms); the direct WiFi helper
  self-check is a privileged boundary, not a latency budget.
- Startup in headless Sway software rendering: warm schema v11 139-155 ms
  window and 1269-1283 ms paint in the final pass (two measured passes
  138-176 ms / 1241-1349 ms); the fresh v4-to-v11 migration set measured
  164 ms/1319 ms on its first run, then 197 ms/1339 ms and 162 ms/1277 ms.
  The first-content budget is a target for the reference Hyprland host, not
  headless software rendering.
- Home Audit synthetic `/24` scan stage: 2.028-2.553 s from the three
  completed persisted runs, well under the 10-minute budget; link-loss abort
  in 2.754 s with partial evidence kept. The audit code is unchanged from
  Sprint 06; no live audit was rerun in this proof.
- Sprint 14 packaging proof (`docs/proof/sprint-14-packaging.md`): package
  built from clean `e546664` in 6m8.892s, 6,889,748 bytes SHA-256
  `211f23f9b5ad5aee267e2850324aada850adab42edc7155142d356a8fc532e46`, binary
  13,237,472 bytes SHA-256
  `16c2769b52a3661c63e781e73ea07c704e7690d2df58cc2fc29c62f2c5a7fea0`, helper
  2,406,752 bytes SHA-256
  `1f674f8827ae3224cf59cf7ae213b0aa2189df46c82076b2e4ae6f9e80d5374f`;
  `package_audit --package` passed; clean rootfs `fakeroot pacman -U` (exit 0,
  `crucible 0.1.0-1`, 25 files) and `gtk-launch com.santolass.crucible` proof
  under headless Sway (`app_id=crucible`); terms accepted and persisted, Doctor
  setup showed Helper Ready / Polkit policy Installed / agent not running /
  optional sudo rule not verifiable with remediation, Settings switched to
  pt-PT and persisted; clean checkout gate `e546664` 5m17.295s; CI runs
  50142695202 (4m30s on b73e299) and 50143706806 (5m38s on 08dab92) green;
  screenshots `m6-first-run.png`, `m6-home-doctor.png`,
  `m6-doctor-setup.png`, `m6-settings-language.png`, `m6-home-pt-PT.png`.
- WiFi real proof: isolated MT7612U session with `wlo1` route/gateway intact;
  monitor channel 6; injection probe passed in 9.055 s; 10 s capture stored
  private 0600 PCAP/CSV; MAC change/restore; clean stop restored
  NetworkManager, managed type and `wlo1`; kill -9 + relaunch recovered
  namespace/journal automatically; hwsim lab handshake verified and cracked
  to `cruciblelabpass` (`docs/proof/sprint-07-wifi.md`). Not rerun here.
- M4A, Sprint 09, Sprint 10, Sprint 11, Sprint 12 and Sprint 13 real app proofs
  remain in `docs/proof/sprint-08-m4a.md`, `docs/proof/sprint-09-msf.md`,
  `docs/proof/sprint-10-lab.md`, `docs/proof/sprint-11-ble-geomac.md`,
  `docs/proof/sprint-12-ble-hfp.md` and `docs/proof/sprint-13-lab-library.md`;
  not rerun here.
- Categorical security invariants listed above, with tests for template
  validation/confirmation/mode gates, exact Hydra/Cameradar/msfvenom argv,
  RTSP userinfo stripping, report redaction and private exclusive files,
  Metasploit content/wiring guards, private module/payload install, lab target
  guard/reset/replay, terminal event buffering, Sprint 10 lab content/wiring/
  isolation/limits/licence guards and live Podman proofs, Sprint 11 BLE
  content/wiring guards (single write gateway, no flooding, Safety Mode gates,
  simulator modes, no persistence), BLE parser/crypto/simulator/scope tests,
  GeoMac WLoc/import/export/redaction/private-file tests and
  `check_geomac_wiring`, Sprint 12 `check_hfp_wiring`, Sprint 13
  `check_lab_package_wiring` and Sprint 14 `check_packaging`,
  `check_i18n_wiring`, `check_test_patience`, `license_audit.py` and
  `package_audit.py`.
- Quality evidence: 407 Rust passed + 235 frontend = 642 passing tests
  (13 Rust ignored), Lean Safety mode, audit model (780-line differential) and
  WiFi model (336-line differential), twelve CVE entries, two Arsenal
  templates, four curated MSF presets plus two guided exercises, 29 lab
  content entries (228 files, 7,383 lines), two BLE content files (3,183 lines:
  25 keyed models and 2,878 catalog rows), thirteen variants x three fixtures,
  real Home Audit `/24` runs in `plan/sprint-05.md` and `plan/sprint-06.md`,
  real WiFi proof in `docs/proof/sprint-07-wifi.md`, M4A proof in
  `docs/proof/sprint-08-m4a.md`, Sprint 09 proof in
  `docs/proof/sprint-09-msf.md`, Sprint 10 proof in
  `docs/proof/sprint-10-lab.md`, Sprint 11 proof in
  `docs/proof/sprint-11-ble-geomac.md`, Sprint 12 proof in
  `docs/proof/sprint-12-ble-hfp.md`, Sprint 13 proof in
  `docs/proof/sprint-13-lab-library.md`, Sprint 14 proof in
  `docs/proof/sprint-14-packaging.md`, screenshots in `docs/screenshots/`
  including `m4a-arsenal.png`, `m6-first-run.png`, `m6-home-doctor.png`,
  `m6-doctor-setup.png`, `m6-settings-language.png` and
  `m6-home-pt-PT.png`, CI green, zero known gate warnings.
- Residual risk: Linux/WebKit/SQLite/NetworkManager/cfg80211/USB WiFi
  firmware/BlueZ 5.88/PipeWire 1.6.12/WirePlumber/`pactl`/`pw-record`/curl/
  external tools/root helper; rootless Podman/netavark/conmon/crun/pasta/
  rootlessport/nft and the pulled container images expand the TCB; local lab
  build recipes can invoke package managers/network fetches; the BLE model
  data, crypto crates and bundled map geometry expand the data/dependency base;
  Sprint 14 adds `makepkg`/fakeroot/pacman/strip, packaging XML/desktop/icon
  generation, dynamic i18n chunks and read-only `/proc`/sudoers/polkit setup
  inspection to the release/TCB story; Hydra, Cameradar, `msfconsole` and
  `msfvenom` absent on the reference host; no physical HFP headset or
  vulnerable/patched Fast Pair accessory was tested, so real SCO/audio capture
  and the real end-to-end pairing/account-key lab chain remain fixture/
  simulator proven while the scoped `Agent1` policy and cleanup are
  unit-tested and host diagnostics/fail-closed are app-proven; external HFP
  upload was not exercised against a live endpoint; Apple WLoc is undocumented
  and the live proof returned no location; Tier 1/2 CVE images beyond
  PHP2Shell start/cgroup containment, Shellshock digest pull and the six
  live-proven concept labs were not pulled or exercised live, and
  Spring4Shell/React2Shell/Shellshock/WebLogic/SambaCry/Heartbleed carry
  explicit `patchedRecipe` notes instead of published pinned patched images;
  TeamCity and WebLogic require user-supplied licensed media and were not
  started in the proof; host-wide `sudo pacman -U` and interactive polkit
  authorization were not run because the reference user has no passwordless
  sudo and no polkit agent (clean rootfs pacman transaction + bwrap/`gtk-launch`
  sandbox proof instead); non-core UI pages remain English in v0.1.0; raw
  msfconsole is unfiltered; full mutation report not completed (Tauri rebuild
  cost), Lean not installed in CI, real RF deauth/WPS and physical shared-
  adapter mode not rerun, full IEEE OUI database and token-bucket timing still
  pending. The Home Audit timing is from persisted synthetic events because
  the audit code is unchanged.

### Reproduce

```sh
scripts/bench.sh
scripts/bench-sprint2.sh
scripts/test.sh
npm run lint
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --all-features -- -D warnings
python3 scripts/guards.py
python3 scripts/license_audit.py
python3 scripts/package_audit.py
scripts/models.sh
npx tauri build --no-bundle
python3 /tmp/opencode/proof-p14/measure_floors.py
```

The benchmark scripts were run three times each sequentially after one
warm-up run (product/Doctor tables); the floor commands were computed with a
Python wrapper around three runs of each command, sysfs median over 500
open/read/close cycles of `/sys/class/net/wlo1/operstate` (one run median
10.496 us plus three repeats median 10.321-10.735 us), and helper self-check
over 30 direct spawns with `{"verb":"self-check"}` on stdin. Startup was
measured with `/tmp/opencode/proof-p14/startup.sh` on a headless Sway output
at 1920x1080. The migration set copied `/tmp/s6-proof/state` (schema v4) to
`/tmp/opencode/proof-p14/state-migrate-fresh`; the first run migrated it to
v11 (164 ms window, 1319 ms paint) and the next two measured 197 ms/1339 ms
and 162 ms/1277 ms. The warm set `/tmp/opencode/proof-p14/state-warm-fresh`
was copied from `/tmp/opencode/proof-s13/state-warm` (schema v11), warmed
unmeasured (138-156 ms window / 1275-1291 ms paint), then measured twice
(138-176 ms window / 1241-1349 ms paint, final pass 139-155 ms / 1269-1283 ms).
Rebuild the release with `npx tauri build --no-bundle` after the release
benchmark scripts and before measuring startup, because `cargo test --release`
overwrites `target/release/crucible` with a build that points at `devUrl`.
The Home Audit timing comes from the persisted events of the synthetic
`10.60.0.0/24` runs in `/tmp/s6-proof`; its fixtures are in
`scripts/audit_fixture.py`. WiFi timings and behavior come from
`docs/proof/sprint-07-wifi.md`; Sprint 10–14 live proofs and real-app details
are in `docs/proof/sprint-10-lab.md` through
`docs/proof/sprint-14-packaging.md`.

## Proof run: product, Doctor and tests, after Sprint 15 (signed updates, release check, data cleanup and About)

Date: 2026-12-18. Code at `179b62f` (Sprint 15 feature commit `bea9b7a`,
cleanup fix `fe92e4f`, proof record `db463fc` and CI record `179b62f`). The
measurements were taken on the clean working tree at `179b62f` after the
Sprint 15 gate and CI were green. CI runs 50161272268 (4m18s on `bea9b7a`),
50165461192 (6m17s on `fe92e4f`), 50170634018 (4m38s on `db463fc`),
50171597084 (4m58s on `179b62f`) and 50209716258 (6m23s on proof commit
`76da1b1`) are green; the Sprint 15 proof is in
`docs/proof/sprint-15-updates-data.md`. This section supersedes the
post-Sprint-14 numbers above. No product code changed for the measurements.

Environment: the same Arch/Omarchy reference host, Linux
7.3.6-17-omarchy, rustc/cargo 1.100.0, Node v26.14.0, npm 11.21.3, rootless
Podman 6.2.1, BlueZ 5.88 (`hci0`), PipeWire 1.6.12/WirePlumber, `pactl`
17.0-134-g77d25, curl 8.23.0, Nmap 7.993, `iw` 6.17, Python 3.15.3 and Sway
1.12. Startup used the release binary built with `npx tauri build --no-bundle`
in 210,670 ms (3m30.670s, zero warning/error lines, 14,204,904 bytes, SHA-256
`497243e36ebe1a210c3881024c189fa5d7f13ac28464edebf40608052bfa8e9f`) in a
headless Sway output at 1920x1080 with software rendering. Window mapping was
polled with `swaymsg`; the first painted frame used `grim` and `identify`.
The release helper was 2,977,768 bytes at
`src-tauri/target/release/crucible-helper`, SHA-256
`d7c47197d7a4c4525dd0b8ac804a0f6e378a1dde1a38b9e3eb74afaca0613c00`; the
installed root helper at `/usr/lib/crucible/crucible-helper` remained the older
manually installed Sprint 07 binary. The `sudo` timestamp was expired:
`sudo -n true` failed closed (status 1, password required) in 8-16 ms warm (9-25
ms on first cold runs), and the direct helper self-check was measured as the
user with the JSON request on stdin (four 30-spawn runs: medians 0.834-1.295 ms,
0.939/0.834/0.858/1.295 ms; per-spawn extremes 0.694-4.016 ms; status 0)
instead of through sudo. The host had background load (load average roughly
2-4) during parts of the run, so ranges include that variance; a transient
`bench-sprint2` SQLite `disk I/O error` in a `/tmp` tempdir under memory
pressure was discarded and a fresh warm-up plus three runs completed.

Startup used fresh data sets under `/tmp/opencode/proof-p15`. The migration
set copied the Sprint 06 schema-v4 `/tmp/s6-proof/state` source; a fresh copy's
first run migrated it to schema v12 (142 ms window, 1268 ms paint) and the next
two measured 154 ms/1283 ms and 147 ms/1262 ms (overall 142-154 ms window,
1262-1283 ms paint), and `PRAGMA user_version` was verified as 12. An earlier
first attempt in the same session hit a host-load outlier (791 ms/2271 ms), so
the fresh copy's first run is reported. The warm set copied
`/tmp/opencode/proof-s13/state-warm` (schema v11); one unmeasured warm-up pass
migrated it to v12 (143-147 ms window, 1294-1347 ms paint), then two measured
passes measured 143-189 ms window and 1295-1389 ms paint (first pass 143/1295,
146/1347, 145/1318 ms; second pass 148/1379, 189/1389, 161/1357 ms). The Home
Audit timing is still from the persisted synthetic `10.60.0.0/24` events in
`/tmp/s6-proof` because Sprint 15 only switched the audit to load the active
pack, not the scan/timing logic: the three completed scans have `scan_started`
to `scan_completed` durations 2547 ms, 2553 ms and 2028 ms (range 2.028-2.553
s), and the link-loss audit has `scan_started` to `link_lost` 2754 ms. WiFi
injection and capture values are unchanged from the Sprint 07 real MT7612U
proof in `docs/proof/sprint-07-wifi.md`. The release build was rebuilt with
`npx tauri build --no-bundle` after the release benchmark scripts and before
measuring startup, because `cargo test --release` overwrites
`target/release/crucible` with a build that points at `devUrl`
(`localhost:1420`) instead of the bundled frontend.

### Product

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| first window mapped | 143-189 ms warm; v4-to-v12 migration 142-154 ms (first 142 ms) | 1.43-1.89 ms; 1.42-1.54 ms | WebKit/GTK window creation; migration set includes schema v4 to v12 |
| first painted frame | 1295-1389 ms warm; migration 1262-1283 ms (first 1268 ms) | 12.95-13.89 ms; 12.62-12.83 ms | WebKit layout, paint and compositing |
| terminal open + close | 0.568-1.285 ms (runs 0.766, 1.285, 0.568) | 5.68-12.85 us | fork/exec + PTY allocation |
| `list_jobs` (10k jobs, 50 rows) | 0.153-0.221 ms (runs 0.221, 0.208, 0.153) | 1.53-2.21 us | one indexed SQLite query + mutex |
| FTS search (10k documents) | 3.335-3.375 ms (runs 3.335, 3.375, 3.362) | 33.35-33.75 us | FTS tokenizer + query + mutex |
| job log tail (8 MB, 100 lines) | 0.050-0.060 ms (runs 0.060, 0.059, 0.050) | 0.50-0.60 us | 64 KiB window open/seek/read/close |
| same 8 MB, full read | 3.530-4.061 ms (runs 3.530, 4.061, 3.577) | 35.30-40.61 us | linear read of the whole file |
| Home Audit scan stage (synthetic /24, persisted events) | 2028-2553 ms | 20.28-25.53 ms | three concurrent 1.5 s discovery windows + probes |
| `crucible-helper self-check` (direct user run) | four 30-spawn medians 0.834-1.295 ms (0.694-4.016 ms per spawn), status 0 | 8.34-12.95 us | process spawn + exec |
| `sudo -n true` (timestamp expired) | 8-16 ms warm (9-25 ms first), status 1 | 0.08-0.16 ms | sudo/polkit path + process spawn |
| WiFi injection probe on MT7612U (unchanged) | 9.055 s | 90.55 ms | bounded 30-try probe runtime |
| WiFi capture (unchanged) | 10 s requested | 100 ms | deliberate bounded observation window |

The window target is below the cost of creating and painting a WebKit window
before the first Crucible frame. The paint target is roughly one hundredth of
the measured frame. The terminal target is 5.68-12.85 us, below one
`/usr/bin/true` spawn (0-1 ms; one nmap version query costs 3-12 ms and one
`ip -4 route show` 1-3 ms) and one helper spawn (0.834-1.295 ms median); the DB
list target (1.53-2.21 us) is below one sysfs open/read/close (median
10.8-12.6 us across four runs, 3.481-186.312 us extremes); the FTS target
(33.35-33.75 us) is below a simple indexed SQLite list query (153-221 us); the
log-tail target (0.50-0.60 us) is below one open/seek/read/close sequence.

At 8 MB the fixed-window tail is 58.8-71.5x faster than reading the whole file
across paired runs (3.530/0.060 = 58.8x, 4.061/0.059 = 68.8x, 3.577/0.050 =
71.5x); using run extremes the ratio is 58.8-81.2x (min full read / max tail =
3.530/0.060 = 58.8x; max full read / min tail = 4.061/0.050 = 81.2x). Even
the extreme outlier ratio stays below 100x, and the paired runs are 59-72x;
the ratio grows with file size, but that is an implementation comparison, not
100x faster than the current tail itself.

The Home Audit scan contains three concurrent 1500 ms discovery windows (mDNS,
SSDP and ONVIF), already 59-74 times the 100x target before Nmap, HTTP, TLS,
RTSP or ONVIF probes. The real injection probe and a requested 10 s capture
have their own deliberate runtime; their 100x targets are below tool startup
and the observation-window semantics. The direct helper self-check target of
8.34-12.95 us is below a single `/usr/bin/true` spawn and the helper self-check
itself; the sudo-invoked path is a privileged boundary, not a latency budget.

### Doctor

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| `doctor.build_report` cold | 14.201-15.447 ms (runs 14.201, 15.447, 14.590) | 142.01-154.47 us | version probes for installed tools + adapter/sysfs + setup checks |
| `doctor.build_report` warm | 2.864-3.141 ms (runs 3.141, 2.864, 2.919) | 28.64-31.41 us | adapter/sysfs collection + polkit agent `/proc` scan + policy/sudoers metadata + version cache |
| `tools.detect_all` cold | 10.854-17.718 ms (runs 10.854, 17.718, 13.997) | 108.54-177.18 us | process spawn per installed tool |
| `tools.detect_all` warm | 0.071-0.110 ms (runs 0.071, 0.077, 0.110) | 0.71-1.10 us | in-memory cache lookup |
| `adapters.collect` | 0.998-1.100 ms (runs 1.100, 0.998, 1.059) | 9.98-11.00 us | directory + sysfs reads |
| `settings.get` median | 0.0000-0.0001 ms (runs 0.0000, 0.0001, 0.0001) | 1 ns (<=0.000001 ms) | function call + mutex |
| one `/usr/bin/true` spawn | 0-1 ms (mostly 1 ms) | 0-10 us | kernel fork/exec |
| one `nmap --version` | 3-12 ms (mostly 4-7 ms) | 30-120 us | external binary startup |
| one sysfs open/read/close | four run medians 10.8-12.6 us (11.385, 10.796, 11.079, 12.636; 3.481-186.312 us extremes) | 0.108-0.126 us | kernel + filesystem |
| one `ip -4 route show` query | 1-3 ms | 10-30 us | external binary startup |
| one `sudo -n true` | 8-16 ms warm (9-25 ms first), status 1 | 0.08-0.16 ms | sudo/polkit path + process spawn |
| `crucible-helper self-check` (direct user run) | four 30-spawn medians 0.834-1.295 ms | 8.34-12.95 us | process spawn + exec |

Cold Doctor cannot reach 142.01-154.47 us because one `/usr/bin/true` costs
0-1 ms (roughly 6-10 times the whole target), one `nmap --version` costs
3-12 ms and the installed-tool probes themselves run in that cold path. Cold
tool detection cannot either, for the same spawn floor. Warm Doctor cannot
reach 28.64-31.41 us because `adapters.collect` alone costs 0.998-1.100 ms and
the warm cache only removes the version probes, not adapter/sysfs collection;
the Sprint 14 read-only polkit-policy stat, `/proc` polkit-agent scan and
sudoers readability check remain in Doctor and the measured warm values
(2.864-3.141 ms) stay inside the 5 ms warm budget. `settings.get` is already a
lock and clone; a 1 ns path is below the cost of the mutex and function call.
Audit scope also starts trusted `ip` processes; one query is 1-3 ms, already
above the Home Audit scan target before any network probe.

Removing the external probes, adapter evidence, setup checks or root helper
boundary would make the Doctor faster and useless. The fixed floor is the
evidence itself.

### Tests

| Workload | Measured | 100x target (current/100) | Fixed floor |
|---|---:|---:|---|
| full `scripts/test.sh` gate (warm) | 18965-31127 ms across five consecutive runs (18965, 23361, 31127, 26579, 22411) | 189.65-311.27 ms | guards + sign/update/license/package audits + lint + build + compile + Lean models |
| release build (`npx tauri build --no-bundle`) | 210670 ms | 2106.70 ms | rustc/link + WebKit release build |
| `guards.py` alone | 1006-1366 ms (runs 1366, 1006, 1226) | 10.06-13.66 ms | Python startup + file scan + all guards |
| `license_audit.py` | 324-535 ms (runs 535, 368, 324) | 3.24-5.35 ms | cargo metadata + SPDX/notices/license checks |
| `package_audit.py` | 52-75 ms (runs 75, 53, 52) | 0.52-0.75 ms | XML/desktop/icon/PKGBUILD checks |
| `update_audit.py` | 60-74 ms (runs 74, 62, 60) | 0.60-0.74 ms | envelope/OpenSSL/payload/PEM checks |
| `sign_update.py --self-test` | 61-68 ms (runs 68, 61, 63) | 0.61-0.68 ms | OpenSSL keygen/sign/verify |
| `npm run lint` | 3235-4325 ms (runs 3861, 4325, 3235) | 32.35-43.25 ms | Node startup + ESLint |
| `npm run build` | 4766-5881 ms (runs 4766, 5881, 5637) | 47.66-58.81 ms | Node startup + Vite/TypeScript |
| Rust test run (`cargo test`) | 7487-10381 ms (runs 9371, 10381, 7487) | 74.87-103.81 ms | cargo + 422 Rust tests + Lean differentials |
| `scripts/models.sh` | 1717-1772 ms (runs 1717, 1772, 1734) | 17.17-17.72 ms | Lean typecheck of two models |
| `cargo fmt --check` | 484-551 ms (runs 551, 487, 484) | 4.84-5.51 ms | rustfmt process |
| `cargo clippy -D warnings` | 185-281 ms (runs 281, 195, 185) | 1.85-2.81 ms | cargo + rustc |
| one `python3 -c pass` | 8-14 ms | 0.08-0.14 ms | Python startup |
| one `node -e 0` | 22-40 ms | 0.22-0.40 ms | Node startup |
| one `cargo --version` | 6-17 ms | 0.06-0.17 ms | cargo startup |

The gate now runs **670 passing tests** (422 Rust passed + 248 frontend; 13
Rust tests are ignored manual benchmarks or environment-specific checks).
At the 100x target of 189.65-311.27 ms, each test would have 283.1-464.6 us
including guards, audits, lint, build, compilation and both Lean models; the
current run is about 28.3-46.5 ms per test. `cargo fmt --check` alone takes
484-551 ms, 1.6-2.9 times the entire gate target; `guards.py` alone takes
1006-1366 ms (3.2-7.2x); `scripts/models.sh` takes 1.717-1.772 s
(5.5-9.3x); `npm run lint` takes 3.235-4.325 s (10.4-22.8x); `npm run build`
takes 4.766-5.881 s (15.3-31.0x); the Rust test run takes 7.487-10.381 s
(24.1-54.7x). Even making every test free would leave the gate above its 100x
target. The release build target of 2106.70 ms is about one hundredth of the
measured 210.67 s rustc/link/WebKit build.

### Why 100x faster is impossible, formally

Amdahl's law: if a fraction of a workload has a fixed cost `F`, the optimized
time cannot be below `F`. If the current time is `T`, 100x faster requires
`T/100 >= F`, or `F <= T/100`. In the tables above the fixed floor is already
above `T/100` on the dominant paths of all three layers:

- **Product:** WebKit window creation and paint (1.43-1.89 ms / 12.95-13.89 ms
  targets vs 143-189 ms / 1295-1389 ms warm actual; migration first 142 ms /
  1268 ms, range 142-154 / 1262-1283 ms), fork/exec + PTY (5.68-12.85 us
  target vs 0.568-1.285 ms), the SQLite/FTS prepare/step and mutexes
  (1.53-2.21 us and 33.35-33.75 us targets vs 0.153-0.221 ms and 3.335-3.375
  ms), the log-tail syscall (0.50-0.60 us target), the Home Audit's three
  1.5 s discovery windows (20.28-25.53 ms target), helper process boundary
  (8.34-12.95 us target vs 0.834-1.295 ms median direct, 8-16 ms sudo warm),
  the real injection probe (9.055 s vs 90.55 ms target) and the 10 s capture
  window (vs 100 ms target).
- **Doctor:** external `--version` processes for installed tools, adapter
  sysfs reads (0.998-1.100 ms), the mutex/function-call floor of settings,
  trusted `ip` queries for audit scope, the Sprint 14 read-only polkit/sudoers
  setup checks and sudo/helper startup.
- **Tests:** rustfmt, clippy, Python/Node/cargo startup, the compiler, release
  linking and two Lean model typechecks. These run once per gate regardless of
  test count.

Only paths whose fixed floor is negligible can beat 100x. The only such
observed comparison remains the fixed-window log tail relative to a full-file
read (58.8-71.5x across paired runs at 8 MB, 58.8-81.2x using run extremes,
growing with file size), which is an alternative implementation, not 100x
faster than the current tail. The release build target is 2106.70 ms while the
actual toolchain/link step is 210.670 s, and the gate target is smaller than
`cargo fmt --check` alone (484-551 ms) for its whole range. A micro operation
could be rewritten in theory, but the product, Doctor and gate are dominated
by floors outside the rewritten code.

### Why "100x safer" is not a statement

Security is a partial order over threats and properties, not a ratio scale. The
trusted computing base includes Linux, 300 normal Rust packages (467 packages
in `Cargo.lock` including build and dev dependencies), 144 dynamic system
libraries for the app (5 for the helper) including WebKitGTK, JavaScriptCore,
GTK, GLib, libsoup, libc, Wayland/X11, SQLite, Rust std, the root-owned
`crucible-helper` binary, Linux network namespaces, cfg80211/mac80211 and the
MT7612U driver/firmware, NetworkManager, sudo/pkexec, external tools including
Nmap, `ip`, `iw`, `rfkill`, `nmcli`, `ethtool`, `openssl`, `airodump-ng`,
`aireplay-ng`, `aircrack-ng` and `curl` 8.23.0, `pactl`/`pw-record`/PipeWire
1.6.12/WirePlumber, and rootless Podman 6.2.1 with its container stack
(netavark, conmon, crun, pasta, rootlessport, nftables) plus the pinned lab
images pulled for earlier proofs (`python:3.12-alpine`, `gcc:14-bookworm`,
`php:8.4.26-apache`, `vulhub/bash:4.3.0-with-httpd`). BlueZ 5.88 /
bluetoothd / D-Bus and `bluer` are in the BLE runtime path; the scoped
`org.bluez.Agent1` pairing path and HFP PipeWire/BlueZ audio capture are part
of that base. The BLE model metadata and keys come from the bundled KU Leuven
WhisperPair artifact (CC BY 4.0) and the GeoMac outline from bundled Natural
Earth data. Hydra, Cameradar, `msfconsole` and `msfvenom` are registered
optional tools and are absent on the reference host. The `.crucible`
package parser/installer and authoring path (zip caps, checksum and Ed25519
verification, signer-key pinning, unsigned policy gating, private `create_new`
installs, no execution/upload/auto-start), the local author signing key
(`data/crucible/lab/signing.key`, private 0600), the user-supplied-media
approval gate (`lab_media_acks`, never-pull/redistribute policy) and
`ed25519-dalek` with its curve25519/fiat-crypto crates remain. Lab content is
29 labs, 228 files and 7,383 lines (including 12 Tier 2 CVE entries whose
images are referenced only by pinned digest or documented as user-supplied
media; no proprietary image is bundled).

Sprint 14 adds the release/package surface: the `packaging/arch/PKGBUILD`,
`scripts/package-arch.sh` and its `artifacts/` source archive with injected
SHA-256, the `makepkg`/fakeroot/pacman/strip build-and-install toolchain used
for the package proof, the desktop entry and generated hicolor icons, AppStream
metadata, the polkit policy XML for `pkexec /usr/lib/crucible/crucible-helper`,
the optional helper-only sudoers example and `/dev/rfkill` uaccess udev
example (both never installed by default), the dynamic `en`/`pt-PT` UI catalog
chunks, `scripts/license_audit.py` and `scripts/package_audit.py`, and the
read-only Doctor setup checks (polkit policy file stat, `/proc` polkit agent
scan, sudoers file readability).

Sprint 15 adds the update-trust and data-lifecycle surface: the pinned
Ed25519 update public key compiled into `src-tauri/src/updates.rs`
(`19f2e1f68d653eb7007eeaa5133fc5c5558e148e3b9fdd2bc2073166ce8a93b2`,
fingerprint `bd26765bad87c30b`), the offline private signing key held outside
the repository, `scripts/sign_update.py` and its `openssl pkeyutl` signing
path, the `crucible.signed-update/v1` envelope parser and size caps,
`scripts/update_audit.py` and the committed signed release manifest
(`packaging/update/release.json` with payload SHA-256
`d8f887a89090766822f06876d9ff9de49f04f7e0b4656e6016e29827989e6881` and public
PEM `release.pub.pem`), the fixed-URL HTTPS release check through fixed-argv
`curl` against `raw.githubusercontent.com` (DNS/TLS/CA/GitHub network path),
manifest URL/checksum/size validation, the local signed CVE pack update file
parser, private 0600 payload storage under `cve-pack/`, schema v12
`cve_pack_updates`, active-pack re-verification/fallback, read-only data
inventory and recursive cleanup with no symlink following, SQLite
wipe/VACUUM/WAL checkpoint and settings reset, embedded legal/license documents
and About UI, the new `check_update_wiring`/`check_data_cleanup_wiring` guards,
`sign_update.py`/`update_audit.py` audits, the Settings lifecycle hook/panels
and the release manifest key-verification step. The package counts remain
**300 normal Rust packages / 467 lock packages** and **144/5 dynamic
libraries**; no new Rust or frontend runtime dependency was added. Sprint 15
adds +2,581/-47 Rust lines (net +2,534) and +1,911/-2 TS/TSX lines (net
+1,909) in the diff from `3ddfb17` to `179b62f`; the app's own code is now
**58,349 Rust lines** and **33,362 TypeScript/TSX lines (40,637 including
7,275 CSS)**, and keeps 2 bundled BLE content files (3,183 lines: 25 keyed
models and 2,878 catalog rows). The new update path is a new trust root and
network capability, not a monotone safety improvement; the offline signing
key, pinned key correctness, fixed manifest host and WebKit runtime cache
under `$XDG_DATA_HOME/com.santolass.crucible` remain outside the app's own
verification. None of these third-party components is verified by this
repository.

A 100x risk reduction would require a complete threat model and a verified
trusted computing base, and it would still fail against an adversary who
chooses a new strategy. A change that removes one class of root-code or
network-abuse risk can be worth everything in one threat model and nothing in
another; counting findings can be gamed by renaming them. The app intentionally
executes network tools, moves radios, talks to LAN devices, runs disposable
containers, records local audio at explicit user action, sends an explicit WLoc
request to Apple and an explicit user-confirmed HFP upload at privacy C,
verifies/applies signed user-provided update files, checks a signed release
manifest over HTTPS, and imports `.crucible` packages and can start
user-supplied licensed lab images; removing that capability would make it
safer and useless.

What is provable is categorical: no generic root runner, no shell, strict CSP,
argv-only execution, no `unsafe`, private 0600/0700 settings/logs/journal/
captures, bounded output/requests/timeouts/captures, helper UID drop and
capability bounding, wiphy-only namespace move, target-only rfkill, regulatory
watchdog/restore, no global `pkill`/`airmon-ng check kill`, shared-adapter
explicit opt-in and transient monitor cleanup, capability matrix hiding
unproven actions, Destructive gate for deauth/WPS, bounded targeted deauth
with broadcast off by default, WPS/PIN redaction, masked adapter MACs in UI,
URL userinfo rejection, process-tree termination, one Safety Mode boundary,
audit level ceiling, destructive home-audit content refused, per-device
intrusive opt-in gated in Rust and Lean, one scope guard that rejects
public/CGNAT/link-local/VPN/loopback/wide targets, gateway containment,
one-attestation scope declaration, off-link ONVIF/UPnP target rejection, XML
entity/XXE rejection, no redirects or body storage in CVE checks,
in-scope-only probes, link-loss cancellation with no auto-resume, search that
never indexes MAC/OUI/serial, share-report redaction at build time, and
migrations that preserve v3/v4/v5/v6/v7/v8/v9/v10/v11 rows. Sprint 08 adds:
Arsenal variables are typed and substituted into one argv element, a template
run requires explicit confirmation and a live Safety Mode check, Hydra/
Cameradar jobs must match Crucible's exact argv shape in `run_job`, RTSP
userinfo is stripped, and the project report removes handshake passphrases/
SSIDs/BSSIDs and secret argv values when redacted while files use `create_new`
0600. Sprint 09 adds: Metasploit content is schema-validated and
embedding-guarded; `msf.rs` has no Safety Mode gate and carries an explicit
no-filter/never-run user module warning; raw console uses the resolved binary
with fixed empty argv and a scrubbed environment; module/session calls use
fixed `-q -x` strings and bounded output; user module archives reject
traversal, symlinks and oversize/duplicate/non-`.rb` entries and install
private 0600 files without running them; msfvenom exact argv and payload/
format/host/port allowlists are validated in `run_job` and output is
restricted to the private `payloads` directory; lab sessions refuse public
IPs, host interfaces and mismatched ports before storing a row, reset clears
target state only, replay keeps the earlier transcript/code and gets a new run
id; schema v7 migrates v6 without losing rows; terminal output is buffered
replay-once so fast sessions do not lose data. Sprint 10 adds: lab content is
schema-validated and embedding-guarded; lab networks are `--internal
--disable-dns` with loopback-only published ports; targets run with
`--cap-drop ALL`, `no-new-privileges`, equal memory/swap, CPU/PID/nofile/tmpfs/
runtime limits, no host mounts/devices, a container-netns low-port sysctl and
an inspect guard; rootless-netns nft rules drop link-local egress and any
discovered gateway; the target guard rejects public IPs, host interfaces/IPs,
the default gateway, loopback and out-of-subnet targets; images are digest-pinned
and `--pull=never`, with explicit confirmed digest approval for pulls; local
builds run in a private 0600 scratch context with `--no-cache --pull=never`;
exploit scripts carry an env token/CIDR guard and run only in an ephemeral
attacker container on the lab network; reset removes containers/network/
volumes/ports/nft and replay preserves the old record/transcript with a new
run id; orphan cleanup is label-scoped; Safety Mode has no gate in
`lab.rs`/`lab_content.rs`; lab content guard rejects CC BY-NC-SA and missing
warnings/tests/pins; the embedded target shell is fixed-argv `podman exec -it`
with a bounded transcript. Sprint 11 adds: BLE scans only on an explicit
action, Fast Pair is the default filter and all-BLE requires privacy
acknowledgement, advertisement history dedupes by payload hash/4 dBm bucket
with 24 h retention and purge, addresses are masked in UI/evidence/exports,
malformed Fast Pair payloads are data not panics, the model database is
embedded/licence-checked/on-curve and missing keys fail closed before connect,
write-ACK-only and pairing-mode advertisements are never Vulnerable, KBP
requests are verified for address/salt and responses decrypted/validated by
type/address, `guarded_write` with `LabScope` is the single write gateway
(verify scope forbids passkey/account key/Pair), the lab chain requires
Destructive and one named 10-minute lab target cleared/cancelled on Safety
Mode drop, no flood API exists, one account-key write is allowed, account/
session keys are zeroized and never stored/logged/exported, simulator modes
are loopback-only and discard validated keys, GeoMac pins/imports validate
every row before insert with dedupe/caps, WLoc uses fixed-argv HTTPS curl with
a private 0600 request file and explicit single-BSSID action (no pin on miss),
exports escape XML/CSV and guard formula prefixes, mask BSSIDs by default with
explicit opt-in, and write private 0600 `create_new` files without upload;
schema v9 migrates v8 without losing rows. Sprint 12 adds: BLE privacy levels
A/B/C persist only the policy and keep account/session keys never persisted/
logged/exported/uploaded at every level; HFP diagnostics use fixed-argv
`pactl -f json` with a scrubbed environment plus only the resolved user
runtime directory; capture requires Destructive Safety Mode, a privacy-scope-
checked target (lab-only at A/B, explicit normal devices at C), and a verified
`bluez5` `Audio/Source` `bluez_input.*` node matching the target address with
HFP profile/codec, refusing host microphones and other devices; capture uses
fixed-argv `pw-record` mono s16, 1-60 s and 4 MiB caps, private 0600
`create_new` temp/final files, WAV finalization, silence rejection, SHA-256
metadata, delete on stop unless explicitly kept, explicit delete, AES-256-CTR
+ HMAC-SHA256 authenticated `.cruhfp` recordings at B/C with a separate private
0600 local recording key, Safety Mode drop and privacy-level change
cancellation, and schema v10 `ble_hfp_recordings` with no account/session/key
columns migrating v9; upload requires privacy C, Destructive mode, explicit
per-run confirmation and a validated HTTPS endpoint with fixed curl
`--proto =https`, TLS 1.2, timeout and file cap, with temp upload files always
removed and upload status audited; real BlueZ pairing registers a never-default
scoped `Agent1`, explicitly denies pin/passkey/authorization/service requests,
validates the target address and six-digit passkey, refuses already-paired
devices, and aborts/unregisters on rejection or disconnect. Sprint 13 adds: 29
embedded labs are schema-validated and file-embeddable with original guarded
exploits and per-variant pinned bases/images; wrong-architecture, low-CPU and
low-memory hosts hide heavy or incompatible labs (GitLab hidden at the 8 GB
budget test); user-supplied proprietary media must be non-redistributable with
a licence notice, has no pull plan, `pull_image` refuses it, and `lab_start`
refuses until the notice SHA-256 is acknowledged in `lab_media_acks`;
`.crucible` packages are zip containers capped at 32 MiB / 512 entries / 2 MiB
per entry / 16 MiB expanded, reject absolute/`..`/backslash/control names,
symlinks, duplicates, extra or missing files, verify complete SHA-256 checksums
and Ed25519 signatures over `checksums.sha256`, require a pinned signer key per
author or explicit pin, require global unsigned policy or one-time trust for
unsigned packages, install only selected labs with private 0600 `create_new`
files, never execute, upload or auto-start, and reject already-bundled ids;
authoring validates the whole lab in memory before writing and stores the local
Ed25519 signing key private 0600; schema v11 adds `lab_packages`,
`lab_trusted_keys` and `lab_media_acks` and migrates v10 without losing rows.
Sprint 14 adds: the Arch package installs the binary, root-owned 0755 helper,
desktop entry, icons, AppStream metadata, polkit policy and optional examples
under `/usr/share/crucible/`; `scripts/package-arch.sh` refuses a dirty tree,
archives tracked source, injects the SHA-256 into the staged PKGBUILD and never
calls sudo; `package_audit.py` and `check_packaging` verify modes, ownership,
XML/desktop scopes and docs; the optional sudoers example is never installed
into `/etc/sudoers.d` and permits only `NOPASSWD` on the exact helper path; the
optional udev rule is never installed into an active udev directory and only
grants `uaccess` for `rfkill`; `Language` defaults to English for old settings,
accepts only `en`/`pt-PT` and catalogs keep identical keys/placeholders;
`vitest.config.ts` has one shared 30 s test timeout and `test.sh` fails on Vite
warnings; `/proc` polkit-agent detection and policy/sudoers checks are
read-only and report `null` when unreadable. Sprint 15 adds: signed update
envelopes verify schema, payload SHA-256 and Ed25519 signature over exact bytes
with size caps and `deny_unknown_fields`; CVE pack preview writes nothing and
rejects non-regular/symlink/relative/oversize files; install requires
`confirmed: true`, a newer pack version and pinned-key signature, writes a
private 0600 `create_new` payload and one schema v12 row, re-verifies on load
and falls back to the embedded pack on tamper; no network command exists in
the CVE update path; reset removes the installed file/row; app release check
uses fixed HTTPS URL/argv with `--proto =https`/`--fail`/no `-k`, verifies the
pinned signature, accepts only GitHub Releases asset URLs with no userinfo/
query/fragment, and never downloads/installs/runs pacman/sudo; data inventory
is read-only with home-relative display paths; cleanup requires literal
`DELETE`, refuses while jobs/audits/CVE checks run, clears every SQLite table
and FTS index, checkpoints/truncates WAL, VACUUMs, removes app-owned files
without symlink traversal, resets settings and returns to the terms gate
without touching system tools/packages; About documents are embedded legal
files and upstream commit `7590566`. Those are invariants with tests, not a
multiplier.

### Why zero bugs, zero errors and zero warnings cannot be proven

Rice's theorem: every non-trivial semantic property of partial computable
functions is undecidable. "This program is correct for all inputs" is
non-trivial; program equivalence is undecidable. A finite suite samples inputs.
The compiler, kernel, WebKit, hardware, firmware, BlueZ, PipeWire, curl,
container runtime, cryptography crates, packaging tools, OpenSSL signing
scripts, GitHub raw manifest host and external tools are additional
assumptions. "Zero errors" for all runtime inputs and "zero warnings" for all
future compilers and linters cannot be proven either; even compiler
diagnostics are finite checks against one toolchain and one set of flags.

At this commit the gate has **zero known failing checks and zero known
compiler/lint/build warnings**: `scripts/test.sh` is green (five consecutive
runs in this proof: 18965, 23361, 31127, 26579 and 22411 ms), the release build
has no warning/error lines, Vite build has no chunk warning (main 487.53 kB;
dynamic en 32.12 kB and pt-PT 36.37 kB chunks; SettingsPage 26.10 kB), clippy
runs with `-D warnings`, ESLint with `--max-warnings 0`, `cargo fmt --check`
passes, and `scripts/models.sh` typechecks both Lean models. That is a
statement about the checks that ran, not a universal zero.

This is empirical, not only theoretical. Before Sprint 07, four bugs escaped
green gates: the M2A raw-stdout Nuclei bug, ten M2B audit findings (one medium
and nine low), the M2.5 stale `included` bug, and the Sprint 06 schema-v3
migration crash (`CREATE INDEX jobs_audit_idx` before `audit_id`). Sprint 07
added five defects that the unit suite alone did not catch until real
hardware/app/lab testing; all were fixed and locked before the final gate and
CI. Sprint 08 added two defects caught during development and before the final
gate: template and target validation trimmed trailing control characters
(`PORT="80\n"` was accepted until the variable validation test;
`127.0.0.1\n` was accepted by Hydra/Cameradar target validation), and the Hydra
IPv6 plan produced `ssh://[::1]:22` that its own `validate_job_args` rejected.
Both were fixed and locked with `variable_values_are_validated_and_never_split_arguments`,
`plan_validates_the_target_and_builds_exact_args`, and the IPv6 assertion in
`plan_validates_single_credentials_and_service_url`. Sprint 09 added four
defects caught during development and the real-app proof before the final gate
and CI: the lazy Metasploit page lacked xterm/terminal CSS so the PTY rendered
blank; terminal output emitted before a React view subscribed was lost (fixed
with replay-once terminal buffering and `terminal-buffer.test.ts`); an instant
msfvenom job exited before `activePayloadRef` was set and left the payload
`running` (fixed by rechecking `listJobs` after setting the ref and re-verified
in the real app); and replay left the earlier session selected while the Lab
page still said there was no MSF lab profile/session store (fixed by selecting
the new replay session and correcting the copy). Sprint 10 added five defects
caught during development, the live Podman proofs and the real-app proof before
the final gate and CI: the local build cache reused the vulnerable `ENV
VARIANT` layer for the patched image without `--no-cache`;
`php:8.4.26-apache` could not bind port 80 under `--cap-drop ALL` (fixed with
the container-netns `net.ipv4.ip_unprivileged_port_start=0` sysctl and guard);
rootless internal networks with `--disable-dns` assign `10.42.<n>.1` to the
first container and have no gateway (fixed target guard and gateway-aware nft
rules); switching labs kept another lab's active session in the workbench
(fixed with a page filter and test); and subnet conflict retry only matched
"already exists/overlap/conflict", missing Podman's "already used" message
(fixed with `network_conflict_message` and a test). Sprint 11 added seven
defects caught during development, the real-app proof and proof review before
the final gate and CI: the basic KBP response salt width was initially treated
as 7 bytes instead of 9 (fixed and locked by the basic/extended round-trip
test); WLoc MAC normalization reused a colon-only parser and rejected
hyphenated BSSIDs (fixed with separator-tolerant 12-hex normalization);
imported GeoMac pins without a source were tagged `import` instead of deriving
lookup/scan/cracked from the category (fixed by
`normalize_source(None, category)`); BLE name sanitisation left a trailing
space after removing a control character (fixed by trimming after filtering);
the main frontend chunk crossed Vite's 500 kB warning after adding BLE/GeoMac
wiring (fixed by lazy-loading ToolboxPage, SettingsPage, CvePage and
HomeAuditPage, main 469.95 kB); the BLE verification history table allowed
long reasons to overlap the Action column and push "View evidence" off-screen
(fixed with fixed table layout and a higher specificity wrapping rule,
re-verified in the final screenshot); and the first simulator screenshot
included the host adapter's real Bluetooth address (redacted before commit).
Sprint 12 added three defects caught during development and the real-app proof
before the final gate and CI: PipeWire `pactl`/`pw-record` lost
`XDG_RUNTIME_DIR` under the scrubbed command environment and failed with
`Connection refused` in the real app (fixed with `capture_argv_with_env`
passing only the resolved user runtime directory, locked by
`capture_with_env_passes_the_wire_runtime_directory_after_scrubbing`);
`parse_pactl_info_json` preferred `server_string` (socket path) over
`server_name` (`PulseAudio (on PipeWire 1.6.12)`), fixed and re-verified live;
and pairing address normalization passed a separator-stripped 12-digit string
to colon-only `mac_to_bytes`, fixed with direct hex parsing and locked by
`scoped_agent_only_confirms_the_lab_target_with_a_six_digit_passkey`. Sprint 13
added three defects caught during the live Podman test, the real-app proof and
CI before the final green CI: the deserialization concept exploit lacked
`base64`/`pickle` imports and failed its live vulnerable run (fixed in the
content and re-run green); the fake-Podman catalog test assumed all 29 labs
were visible on every host while the 2-CPU CI runner correctly hid heavy labs
(fixed to compare against `entry_from_manifest` for the actual host budget);
and a pre-existing BLE account-key test was probabilistic because it used
`AccountKey::generate()` with a wrong-key decrypt assertion that fails 1/128
of the time (fixed to a fixed account key in `6e09ac5`). Sprint 14 added five
defects caught during the package build, gate and proof before the final CI:
makepkg's system LTO/debug options caused undefined `sqlite3_*` symbols
against the Rust bundled SQLite archive (fixed with `options=(!lto !debug)`
and required by package audit/guard); `scripts/package-arch.sh` wrote packages
into the Vite `dist/` directory and broke the frontend build with
EACCES/emptyDir (moved to `artifacts/` with a guard); the desktop entry used
`StartupWMClass=com.santolass.crucible` while the real Sway window reported
`app_id=crucible` (aligned and guarded); two jsdom tests exceeded the default
5 s timeout under cold parallel clean-checkout compilation (added shared 30 s
timeouts and `check_test_patience`); and the main Vite chunk reached
538.40 kB (>500 kB warning) after importing both i18n catalogs (dynamic
catalog chunks, main 482.82 kB, `test.sh` fails on Vite warnings). Sprint 15
added three defects caught by unit tests and the real-app proof before the
final CI: release asset URL validation accepted a query string on a signed
GitHub Releases asset URL (fixed to reject `?` and `#`); the real-app cleanup
notice showed swapped counts (`411 files (10 B)` instead of `10 files (411
B)`) because the removal scanner returned `(files, bytes)` opposite to the
caller (replaced the tuple with a named `ScanTotals` struct and strengthened
the test to the exact removed file count); and the CVE pack replace path read
the previous update row after replacing it, leaving stale update files (fixed
to capture the previous row before replacement and locked by
`installing_a_newer_pack_replaces_the_previous_update_file`). The historical
total is now **41 recorded defects**. All were fixed before the final
gate/CI; tests, guards and the proof lock them.

The 422 Rust and 248 frontend tests establish zero known failing checks at
this commit, not zero bugs for all inputs. A green gate is evidence, not a
proof.

### What can be guaranteed

- Budgets: Doctor cold <= 50 ms (measured 14.201-15.447 ms) and warm <= 5 ms
  (2.864-3.141 ms, including the Sprint 14 setup checks); terminal open <= 2 ms
  (0.568-1.285 ms); DB list <= 5 ms (0.153-0.221 ms); FTS <= 50 ms
  (3.335-3.375 ms); log tail <= 1 ms (0.050-0.060 ms); the direct WiFi helper
  self-check is a privileged boundary, not a latency budget.
- Startup in headless Sway software rendering: warm schema v12 143-189 ms
  window and 1295-1389 ms paint across two measured passes (143/1295,
  146/1347, 145/1318 and 148/1379, 189/1389, 161/1357 ms); the fresh
  v4-to-v12 migration set measured 142 ms/1268 ms on its first run, then
  154/1283 ms and 147/1262 ms. The first-content budget is a target for the
  reference Hyprland host, not headless software rendering.
- Home Audit synthetic `/24` scan stage: 2.028-2.553 s from the three
  completed persisted runs, well under the 10-minute budget; link-loss abort
  in 2.754 s with partial evidence kept. The audit scan logic is unchanged
  from Sprint 06; Sprint 15 only loads the active pack, and no live audit was
  rerun in this proof.
- Sprint 15 proof (`docs/proof/sprint-15-updates-data.md`): gate 670 passing
  tests; final release binary 14,204,904 bytes SHA-256
  `497243e36ebe1a210c3881024c189fa5d7f13ac28464edebf40608052bfa8e9f`; helper
  2,977,768 bytes SHA-256
  `d7c47197d7a4c4525dd0b8ac804a0f6e378a1dde1a38b9e3eb74afaca0613c00`;
  signed CVE pack update payload SHA-256
  `ddb1f22463d8a4d74b52ff99c0415d9f1e4b3c99160dc3157b4054d94f33a207` and
  envelope `7ddc310f1d527e2f1a26d356439ced484c6541135c54bdf3c2f355f95ef4e002`
  previewed/installed/restored in the real app with private 0600 payload and
  schema v12 row; live signed release check rendered `Latest signed release:
  0.1.0` / `Up to date` / notes / asset SHA-256; synthetic inventory 13 files
  / 969.9 KiB across 9 categories, 2 projects / 1 job / 1 GeoMac pin, explicit
  `DELETE` cleanup removed 10 files (411 B) / 3 rows, rows only Scratch
  remained, settings removed, private dirs recreated, no deleted row text in
  DB/WAL, terms gate returned; expanded About license with upstream
  `StrykerOSS · commit 7590566`; screenshots `m7-cve-update-preview.png`,
  `m7-cve-update-installed.png`, `m7-cve-update-reset.png`,
  `m7-app-update.png`, `m7-cleanup-inventory.png`,
  `m7-cleanup-confirmed.png`, `m7-after-cleanup.png`,
  `m7-cleanup-notice.png`, `m7-about.png`; CI runs 50161272268 (4m18s on
  `bea9b7a`), 50165461192 (6m17s on `fe92e4f`), 50170634018 (4m38s on
  `db463fc`) and 50171597084 (4m58s on `179b62f`) green.
- WiFi real proof: isolated MT7612U session with `wlo1` route/gateway intact;
  monitor channel 6; injection probe passed in 9.055 s; 10 s capture stored
  private 0600 PCAP/CSV; MAC change/restore; clean stop restored
  NetworkManager, managed type and `wlo1`; kill -9 + relaunch recovered
  namespace/journal automatically; hwsim lab handshake verified and cracked
  to `cruciblelabpass` (`docs/proof/sprint-07-wifi.md`). Not rerun here.
- M4A, Sprint 09, Sprint 10, Sprint 11, Sprint 12, Sprint 13 and Sprint 14
  real app proofs remain in `docs/proof/sprint-08-m4a.md`,
  `docs/proof/sprint-09-msf.md`, `docs/proof/sprint-10-lab.md`,
  `docs/proof/sprint-11-ble-geomac.md`, `docs/proof/sprint-12-ble-hfp.md`,
  `docs/proof/sprint-13-lab-library.md` and
  `docs/proof/sprint-14-packaging.md`; not rerun here.
- Categorical security invariants listed above, with tests for template
  validation/confirmation/mode gates, exact Hydra/Cameradar/msfvenom argv,
  RTSP userinfo stripping, report redaction and private exclusive files,
  Metasploit content/wiring guards, private module/payload install, lab target
  guard/reset/replay, terminal event buffering, Sprint 10 lab content/wiring/
  isolation/limits/licence guards and live Podman proofs, Sprint 11 BLE
  content/wiring guards (single write gateway, no flooding, Safety Mode gates,
  simulator modes, no persistence), BLE parser/crypto/simulator/scope tests,
  GeoMac WLoc/import/export/redaction/private-file tests and
  `check_geomac_wiring`, Sprint 12 `check_hfp_wiring`, Sprint 13
  `check_lab_package_wiring`, Sprint 14 `check_packaging`,
  `check_i18n_wiring`, `check_test_patience`, `license_audit.py`,
  `package_audit.py`, and Sprint 15 `check_update_wiring`,
  `check_data_cleanup_wiring`, `sign_update.py --self-test` and
  `update_audit.py --self-test/audit`.
- Quality evidence: 422 Rust passed + 248 frontend = 670 passing tests
  (13 Rust ignored), Lean Safety mode, audit model (780-line differential) and
  WiFi model (336-line differential), twelve CVE entries, two Arsenal
  templates, four curated MSF presets plus two guided exercises, 29 lab
  content entries (228 files, 7,383 lines), two BLE content files (3,183 lines:
  25 keyed models and 2,878 catalog rows), thirteen variants x three fixtures,
  real Home Audit `/24` runs in `plan/sprint-05.md` and `plan/sprint-06.md`,
  real WiFi proof in `docs/proof/sprint-07-wifi.md`, Sprint 08-15 proofs in
  `docs/proof/`, screenshots in `docs/screenshots/` including `m4a-arsenal.png`,
  `m6-*.png` and `m7-*.png`, CI green, zero known gate warnings.
- Residual risk: Linux/WebKit/SQLite/NetworkManager/cfg80211/USB WiFi
  firmware/BlueZ 5.88/PipeWire 1.6.12/WirePlumber/`pactl`/`pw-record`/curl/
  external tools/root helper; rootless Podman/netavark/conmon/crun/pasta/
  rootlessport/nft and the pulled container images expand the TCB; local lab
  build recipes can invoke package managers/network fetches; the BLE model
  data, crypto crates and bundled map geometry expand the data/dependency base;
  Sprint 14 adds `makepkg`/fakeroot/pacman/strip, packaging XML/desktop/icon
  generation, dynamic i18n chunks and read-only `/proc`/sudoers/polkit setup
  inspection to the release/TCB story; Sprint 15 adds the offline update
  signing key, pinned update public key, `openssl pkeyutl` signing script,
  signed release manifest fetch from `raw.githubusercontent.com` through
  curl/DNS/TLS/CA/GitHub, local signed CVE pack update parser/storage and
  data-cleanup filesystem/SQLite operations; Hydra, Cameradar, `msfconsole`
  and `msfvenom` absent on the reference host; no physical HFP headset or
  vulnerable/patched Fast Pair accessory was tested, so real SCO/audio capture
  and the real end-to-end pairing/account-key lab chain remain fixture/
  simulator proven while the scoped `Agent1` policy and cleanup are
  unit-tested and host diagnostics/fail-closed are app-proven; external HFP
  upload was not exercised against a live endpoint; Apple WLoc is undocumented
  and the live proof returned no location; Tier 1/2 CVE images beyond
  PHP2Shell start/cgroup containment, Shellshock digest pull and the six
  live-proven concept labs were not pulled or exercised live, and
  Spring4Shell/React2Shell/Shellshock/WebLogic/SambaCry/Heartbleed carry
  explicit `patchedRecipe` notes instead of published pinned patched images;
  TeamCity and WebLogic require user-supplied licensed media and were not
  started in the proof; host-wide `sudo pacman -U` and interactive polkit
  authorization were not run because the reference user has no passwordless
  sudo and no polkit agent (clean rootfs pacman transaction + bwrap/`gtk-launch`
  sandbox proof instead); the v0.1.0 Arch package predates Sprint 15 and no
  new package was built for this proof; non-core UI pages remain English in
  v0.1.0; raw msfconsole is unfiltered; full mutation report not completed
  (Tauri rebuild cost), Lean not installed in CI, real RF deauth/WPS and
  physical shared-adapter mode not rerun, full IEEE OUI database and
  token-bucket timing still pending. Delete-everything leaves the empty
  vacuumed SQLite schema files and does not remove WebKitGTK runtime data under
  `$XDG_DATA_HOME/com.santolass.crucible` or shared Mesa shader cache; system
  tools/packages are untouched. The Home Audit timing is from persisted
  synthetic events because the audit scan logic is unchanged.

### Reproduce

```sh
scripts/bench.sh
scripts/bench-sprint2.sh
scripts/test.sh
npm run lint
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets --all-features -- -D warnings
python3 scripts/guards.py
python3 scripts/license_audit.py
python3 scripts/package_audit.py
python3 scripts/update_audit.py
python3 scripts/sign_update.py --self-test
scripts/models.sh
npx tauri build --no-bundle
python3 /tmp/opencode/proof-p15/measure_floors.py
/tmp/opencode/proof-p15/startup.sh /tmp/opencode/proof-p15/state-warm-fresh
```

The benchmark scripts were run three times each sequentially after one
warm-up run (product/Doctor tables); the reported `bench-sprint2` set is the
fresh warm-up plus three completed runs after a transient SQLite `disk I/O
error` in a `/tmp` tempdir under host memory pressure was discarded. The floor
commands were computed with a Python wrapper around runs of each command, sysfs
median over 500 open/read/close cycles of `/sys/class/net/wlo1/operstate`
(four medians 10.796-12.636 us; 3.481-186.312 us extremes), and helper
self-check over 30 direct spawns with `{"verb":"self-check"}` on stdin (four
runs: medians 0.834-1.295 ms, 0.694-4.016 ms per-spawn extremes). Startup was
measured with `/tmp/opencode/proof-p15/startup.sh` on a headless Sway output at
1920x1080. The migration set copied `/tmp/s6-proof/state` (schema v4) to
`/tmp/opencode/proof-p15/state-migrate-fresh2`; its first run migrated it to
v12 (142 ms window, 1268 ms paint) and the next two measured 154 ms/1283 ms
and 147 ms/1262 ms. The warm set `/tmp/opencode/proof-p15/state-warm-fresh`
was copied from `/tmp/opencode/proof-s13/state-warm` (schema v11), warmed
unmeasured (migrating to v12; 143-147 ms window / 1294-1347 ms paint), then
measured twice (143-189 ms window / 1295-1389 ms paint, as listed above).
Component timings were measured with a shell wrapper around three runs of each
command except the release build (one run, 210,670 ms, 0 warning/error lines).
The Home Audit timing comes from the persisted events of the synthetic
`10.60.0.0/24` runs in `/tmp/s6-proof`; its fixtures are in
`scripts/audit_fixture.py`. WiFi timings and behavior come from
`docs/proof/sprint-07-wifi.md`; Sprint 10–15 live proofs and real-app details
are in `docs/proof/sprint-10-lab.md` through
`docs/proof/sprint-15-updates-data.md`.
