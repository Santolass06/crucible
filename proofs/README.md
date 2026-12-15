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

## Home Network Audit Model

`AuditModel.lean` is a self-contained model of the audit scope policy and audit
state/variant gate:

- Scope: `classifyOctets`, `withinSubnet`, `usableHost`, `gatewayInside`, and
  `scopeValid` model RFC1918-only `/24`-or-narrower scope validation and gateway
  usability. Proved: `prefix_wider_than_24_rejected`,
  `public_cgnat_link_local_rejected`, `gateway_must_be_usable`,
  `within_subnet_reflexive`, and `scope_valid_gateway_inside`.
- Audit state: `AuditStatus`, `Event`, `terminal`, and `nextStatus` model a
  terminal-absorbing state machine. Proved: `terminal_never_resumes`,
  `link_loss_aborts`, `scope_change_aborts`, `complete_only_from_running`,
  `complete_only_from_running_open`, and `link_lost_keeps_terminal`.
- Variant gate: `variantAllowed` gates intrusive/destructive variants on audit
  level, global mode, and per-device opt-in/spare flags. Proved:
  `safe_audit_runs_only_safe`, `intrusive_needs_device_opt_in`,
  `intrusive_needs_level_and_mode`, and
  `destructive_needs_spare_and_destructive_mode`.

`lean --run proofs/AuditModel.lean` prints 780 deterministic truth-table lines:

- 378 `scope=<network>,<prefix>,<gateway|none>=<bool>` lines (18 networks x 7
  prefixes x 3 gateway choices).
- 252 `gate=<network>,<prefix>,<gateway>=<bool>` lines for numeric gateways
  (`network+1`, `network+255`).
- 42 `status=<status>,<event>=<nextStatus>` lines (6 statuses x 7 events).
- 108 `variant=<variant>,<level>,<mode>,<intrusive>,<spare>=<bool>` lines.

`complete_only_from_running` concludes `s = .running ∨ s = .completed` because
terminal `completed` is absorbing under `nextStatus`; the open-state corollary
`complete_only_from_running_open` gives `s = .running` when `terminal s = false`.

## Differential test

`src-tauri/tests/audit_model.rs` runs `lean --run proofs/AuditModel.lean` when a
Lean 4 toolchain is available (PATH, `$HOME/.elan/bin/lean`, or `LEAN_BIN`) and
compares all 780 lines with `scope_policy_allows`, `usable_host`,
`advance_status` and `variant_permitted`. `scripts/models.sh` typechecks both
Lean files. CI still does not install Lean and keeps the explicit skip; install
Lean 4.36 or newer to run the differential in the gate.

## WiFi Isolation Model

`WifiModel.lean` is a self-contained model of the WiFi isolation state machine,
capability matrix and per-action Safety Mode gate:

- Phase machine: `Phase`, `Event`, `nextPhase`. Proved: `recover_always_recovers`,
  `recovering_never_resumes`, `stopping_stops_to_restoring`,
  `restoring_returns_host`.
- Capability/action gate: `capabilityManaged`, `capabilityMonitor`,
  `capabilityInjection`, `capabilityAp`, `actionAllowed`. Proved:
  `deauth_needs_destructive`, `wps_needs_destructive`,
  `capture_needs_monitor`, `shared_mac_needs_proof`.
- Shared MAC gate: `sharedMacChangeAllowed`.

`lean --run proofs/WifiModel.lean` prints 336 deterministic truth-table lines:
80 phase transitions, 240 action/gate rows (four capability booleans x five
actions x three Safety Modes) and 16 shared-MAC rows. The Rust test
`the_lean_wifi_model_agrees_with_the_rust_policy` in
`src-tauri/tests/wifi_model.rs` compares every line with `advance_phase`,
`capability_matrix`, `action_allowed` and `shared_mac_change_allowed`.
`wifi_model_vectors_are_non_empty_and_include_the_proven_cases` checks the
proven cases.

## Follow-ups

- CI does not install Lean yet. Add a pinned Lean 4 job, then turn the skip in
  `scripts/models.sh` and the differential test into a failure.
- Add a TypeScript differential for the Safety Mode matrix as well.
