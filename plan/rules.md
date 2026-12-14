# Rules

Copied from `~/.claude/CLAUDE.md` and extended for this project. A rule is added
only after correcting the same mistake twice; the extended rules below are the
ones that already shaped the port.

## Global rules

1. Fix root causes. Before patching a function, grep its callers — fix it once
   where they all route through.
2. Search the repo for an existing helper/pattern before writing a new one.
3. Non-trivial logic leaves one runnable check: an `assert` in `__main__`, or one
   small `test_*.py`, or one Rust `#[test]`.
4. No new dependency for what a few lines do.
5. Answer at the length asked. No unrequested prose.

## Trust comes from code, not prose

Cheapest and most reliable first: an API, then static checks, then runtime proof,
then prose, then human review.

1. A mistake that happened becomes code. Make it impossible to write (a type, a
   proof token, one gateway function), else a lint whose message says what to do
   instead, else a test or a guard script. Prose only for what needs judgment.
2. Clean the old copies right after adding the lint: agents copy whatever pattern
   the repo shows.
3. No comments in code. The why goes into a name, a test, a lint message or an
   `#[expect(..., reason)]`. Only `// SAFETY:` beside `unsafe` stays. A guard
   keeps it so.
4. No fixed waits. Never `sleep` for something to happen: await the event, or
   poll a condition under one shared, generous patience. Tests bind port 0 and
   never free a port to reuse it.
5. Read proof, not code. A change ends with evidence it does what it says: a test
   that fails without it, the real app driven (screenshot, accessibility
   snapshot), and mutation testing on the diff before merging. Critical pure
   logic gets a Lean model tied to the implementation by a differential test.
6. State shared by two ends gets a drawing a test reads (state chart), property
   tests for algebraic claims, and a TLA+ model when the protocol has races.
7. Ban what needs nuance. An API that is only correct with context (`useEffect`,
   raw timers, casts) is disallowed in product code, with one named exception
   zone, instead of documented.
8. Boundaries are directories plus a guard. Separate processes or layers into
   folders and fail the build on cross-imports with a dependency-graph check.
9. Measure quality, not volume. Track revert rate and defects that escaped the
   checks next to throughput.
10. Automate after verification, not before.

## Project rules

1. English for code, UI, docs, commit messages, and CVE content. Portuguese only
   in the conversation with the owner.
2. Personal, authorized testing only. `TERMS.md` is accepted once at first run;
   there is no per-action or per-device consent prompt. The owner is responsible
   for the devices and networks they test. The project does not build malware:
   no persistence on real devices or the host, no credential exfiltration, no
   ransomware, no autonomous propagation. Crucible's own RCE proof runs one fixed
   benign command and stops; its own interactive shells, arbitrary commands and
   persistence demos are limited to `content/lab/` targets on an internal,
   disposable network and are reverted by reset/snapshot. Metasploit is exposed
   as a separate standard tool; its modules are not filtered by the app.
3. Safe by default, intrusive and destructive by explicit global toggle. Every
   CVE has variants with `mode: safe|intrusive|destructive`, a probe,
   false-positive evidence, affected versions, references, a timeout, and a
   warning when destructive. `plan/destructive-mode.md` defines the matrix.
   Intrusive checks need the Lab mode; destructive checks need Destructive mode.
   Neither asks per target.
4. By default the internal WiFi interface (`wlo1` by default) is never used for
   injection, monitor mode, deauth, or WPS; the attack adapter lives in its own
   network namespace. Shared adapter mode is an explicit opt-in with a
   static/monitor/injection probe; it hides unproven actions, warns that
   connectivity may drop, and restores the primary link. A test proves the
   default path never touches `wlo1` and shared mode restores it.
5. Privileged tools receive only `CAP_NET_RAW`, `CAP_NET_ADMIN`, and
   `CAP_NET_BIND_SERVICE` as needed, run as the invoking UID. The root helper
   validates an argv array against an allowlist and never runs a shell.
6. No VNC. The desktop already has a desktop; a second one is not a feature.
7. No `useEffect` in React product code. Side effects belong in stores, event
   handlers, or Rust. The single exception file is named in
   `plan/pitfalls.md` and enforced by ESLint.
8. No comments in code. Rust uses `#[expect(..., reason)]`; TypeScript uses named
   functions, types, and ESLint messages.
9. Every feature in `plan/features.md` names the test that proves it. A feature
   with no proof is not done.
10. GPL-3.0. Keep upstream copyright, `LICENSE`, `THIRD-PARTY-NOTICES.md`, and
    the provenance commit in `plan/CONTEXT.md`. `TERMS.md` is a safety notice,
    not an extra license condition.
11. No personal data in the repository or commit metadata. Exact host, MAC,
    SSID, serial and test logs live in a private folder outside Git. Commits use
    a GitHub noreply address; `scripts/guards.py` fails on known PII and
    non-noreply author emails.
