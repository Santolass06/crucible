# Grill session — Topic 1: product surfaces

Date: 2026-12-13
Participants: owner, agent

## Settled

- Separate catalogs: `content/cve-pack/` for real devices and `content/lab/` for
  disposable local targets. Cross-links only; no shared execution path.
- Pack runner is limited to the fixed proof variant. Lab runner allows arbitrary
  commands, shells and persistence inside the disposable target.
- No per-device authorization. `TERMS.md` is accepted once; the app does not
  verify ownership per target.
- Metasploit normal profile exposes the raw `msfconsole` as-is, with Crucible
  presets/defaults on top. Modules are not filtered; the user chooses. The lab
  profile adds guided exercises, a disposable target, walkthrough and reset.
  See ADR-014.
- One `TERMS.md` gate; Lab appears in the main menu with a `LAB` badge.
- Completed lab sessions are reviewable and replayable. See ADR-015.
- Lab catalog visibility: runtime missing but installable → visible with the
  requirement and install link; hardware-incompatible (arch/RAM) → hidden.
- Guided and free play are both available from the start.
- Lab packages: `.crucible` zip with manifest, checksums and optional
  signature; import validates and never auto-starts; exploit runs in the
  attacker container. Signed packages are preferred; unsigned packages need a
  global opt-in or one package-trust action.
- Metasploit normal profile: curated presets + live module browser + explicit
  user module installation; no app filter after installation. Raw `msfconsole`
  remains available.
- Lab persistence and arbitrary commands are allowed inside the target and
  reverted by reset/snapshot; nothing persists on the host.

## Open

None. Topic 1 is closed; the detailed preset contents are a sprint-level
implementation detail, not a product-surface decision.

## Out of scope

- VM and radio lab details: sprint-level detail session.
- The exact curated preset list is a sprint backlog item.

