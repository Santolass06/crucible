# Grill session — Topic 8: projects, evidence and reports

Date: 2026-12-14
Participants: owner, agent

## Carried from previous topics

- CVE pack and lab are separate surfaces.
- Safety Mode gates normal-app CVE content.
- Lab sessions are reviewable and replayable.
- Evidence and audit have configurable levels.
- Project work must be searchable.

## Settled

- Projects are first-class: name, scope, targets, runs, evidence, lab sessions
  and reports. Everything belongs to a project; a default “Scratch” project
  exists so a quick scan never requires setup.
- Search is a first-class feature, not a filter over project names: it covers
  projects, targets, runs, findings, evidence, CVE IDs, tools, lab sessions and
  reports. Results respect the evidence/redaction level.

- Search index: SQLite FTS5 over projects, targets, runs, findings, evidence at
  the current level, CVE IDs, tools, lab sessions and reports; snippets redacted;
  global with per-project filter. Full evidence is indexed only when enabled and
  the index is rebuilt with a warning.

- Schema: relational SQLite with `projects`, `targets`, `runs`, `findings`,
  `evidence`, `lab_sessions`, `reports`; stable IDs, foreign keys and FTS5.

- Report/bundle: canonical JSON evidence + Markdown/HTML report; optional
  CSV/KML; artifact hashes; consistent redaction; `.zip` bundle with manifest.
  PDF is an optional export, not the source of truth.

- Retention: projects/findings stay until the user deletes them; no auto-delete
  of findings. Logs/full evidence can have a configurable TTL. Delete confirms,
  offers export first, and removes DB/evidence/reports.
- Teaching export: a read-only review bundle (HTML + JSON, no executable lab
  content) shows a project, runs, findings, evidence, lab sessions and reports
  to a teacher/mentor. Redaction by default; full evidence only if explicitly
  included; no upload.

- Search default: global with a project filter; inside a project, default to
  that project with a “search all” toggle.

## Open

None. Topic 8 is closed.
