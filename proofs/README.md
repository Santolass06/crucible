# Proofs

Lean 4 models for pure logic that must not drift from the TypeScript
implementation.

## Safety Mode

`SafetyMode.lean` models `src/features/safety/model.ts`:

- `SafetyMode` has `safe`, `intrusive`, and `destructive`.
- `canRun variant current` is true exactly when `variant` ranks at or below
  `current`.
- `visibleModes current` filters the three modes through `canRun`.
- `canRun_monotone` proves that raising the active mode never removes a
  runnable variant.
- `safe_only_runs_safe` proves that safe mode runs nothing above safe.

Run `scripts/models.sh`. It runs `lean` when installed, otherwise prints an
explicit `SKIP` with the reason and exits 0. Sprint 1 accepts that explicit
skip. The Vitest suite asserts the same matrix against the TypeScript
functions.

## Follow-ups

- CI does not install Lean yet. Add a Lean 4 job once the toolchain is pinned,
  then turn the skip in `scripts/models.sh` into a failure.
- Add the differential test that feeds the compiled Lean model and the
  TypeScript functions the same modes and fails on any mismatch.
