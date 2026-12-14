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
| `doctor.build_report` cold | 10.649-14.137 ms | 106.5-141.4 us | 14 external `--version` probes |
| `doctor.build_report` warm | 1.339-1.434 ms | 13.4-14.3 us | adapter/sysfs collection + cache |
| `tools.detect_all` cold | 12.861-16.130 ms | 128.6-161.3 us | process spawn per tool |
| `tools.detect_all` warm | 0.067-0.107 ms | 0.67-1.07 us | in-memory cache lookup |
| `adapters.collect` | 1.222-1.354 ms | 12.2-13.5 us | directory + sysfs reads |
| `settings.get` median | 0.0001 ms | 0.001 us (1 ns) | function call + mutex |
| one `/usr/bin/true` spawn | 1 ms | 10 us | kernel fork/exec |
| one `nmap --version` | 4-5 ms | 40-50 us | external binary startup |
| one sysfs open/read/close | 1.592-2.712 us | 0.016-0.027 us | kernel + filesystem |
| one `ip -4` address/route query | 2 ms | 20 us | external binary startup |

Cold Doctor cannot reach 106-141 us because it spawns 14 external binaries and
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

- Budgets: Doctor cold <= 50 ms (measured 10.6-14.1 ms) and warm <= 5 ms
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

