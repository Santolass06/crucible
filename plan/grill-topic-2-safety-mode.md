# Grill session — Topic 2: Safety Mode and visibility

Date: 2026-12-14
Participants: owner, agent

## Carried from Topic 1

- Single three-way selector: `safe`, `intrusive`, `destructive`.
- CVE list filters by mode; an entry with no variant for the current mode is
  hidden, not disabled.
- Lab and CVE pack are separate surfaces.
- Metasploit normal profile exposes the raw `msfconsole`; user modules are not
  filtered.

## Settled

- Safety Mode applies to the normal app's CVE content only. It does not gate the
  lab, raw `msfconsole`, user-installed modules, or other external tools. UI
  label: “Safety Mode — normal app”.
- The lab is a separate, isolated, always-available surface with its own stop,
  reset and destructive badges.
- The mode is one global app setting, persisted across restarts; not per project
  or per session. See ADR-011.
- Switching down immediately cancels normal-app jobs above the new mode and
  restores network state; it does not touch lab targets. No per-job prompt; a
  summary shows what was cancelled.

## Settled

- The Safety Mode badge sits in the top bar. Clicking it opens a popover with
  the three modes; Settings has the same control. First run starts in `Safe`
  with a one-time explanation. See ADR-011.

## Settled

- Audit on mode change: timestamp, previous/new mode, user, cancelled job IDs and
  tool names. No targets or output; those stay in the job log with redaction.
  See `plan/architecture.md` logging rules.

## Open

None. Topic 2 is closed.

## Superseded

- The product identity is changing. Topic 2 is paused until the new name and
  product intent are settled in `plan/grill-topic-0-identity.md`.

## Out of scope

- Exact visual design; sprint-level UI detail.
