# Contributing

Thanks for helping Crucible. The project is GPL-3.0 and the plan is in `plan/`.

## Before you code

- Read `AGENTS.md`, `plan/rules.md`, `plan/pitfalls.md` and the relevant
  `plan/` document.
- Open an issue for anything larger than a typo. Use the templates.
- For a lab or CVE entry, say which concept it teaches and whether the target
  is container or VM.
- Do not add a dependency for what a few lines can do.

## Pull requests

- English for code, UI, docs and commits.
- One change per PR; do not mix refactors with features.
- `scripts/test.sh` must pass. UI changes need a real screenshot or accessibility
  snapshot. Critical pure logic needs a Lean model and differential test.
- Mutation testing on the diff: survivors are killed or accepted with a reason.
- No comments in code; use names, tests, lint messages or `#[expect(..., reason)]`.
- No fixed sleeps; await events or poll under one shared patience.
- No personal data in the repo, logs, screenshots or commit metadata. Use a
  GitHub noreply address.
- Safety: no per-action consent prompts, no malware, no persistence on real
  devices, no credential exfiltration. Destructive demos are opt-in through the
  global Safety Mode; lab content stays local and disposable.

## Content contributions

- Labs need a vulnerable/patched pair, reset, isolation, license and walkthrough.
- CVE entries declare `mode`, probe, false-positive evidence, references and a
  warning for destructive variants.
- Nuclei templates are vendored/pinned; no bulk upstream import.
- Reuse ideas, not proprietary text or assets. Record licenses and attribution.

## Review

Maintainers review for correctness, proof, safety and scope. A green test is not
proof by itself; state what was tested and what was mocked.
