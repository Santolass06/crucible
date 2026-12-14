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
