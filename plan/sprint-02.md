# Sprint 02 — M1 terminal, Nmap, jobs, search

Status: done
Mode: gate-driven, parallel workstreams with fixed interfaces

## Goal

Make Crucible usable for a real quick run: open a local PTY terminal, run Nmap
with a profile, watch live output, cancel it, keep history, export XML/text, and
find tools, projects and jobs from the command palette. The dashboard shows the
recent activity.

## Scope

- Terminal: local PTY shell, tabs, resize, copy/paste, close kills the child.
  No root shell in M1; the terminal is a user shell.
- Nmap: profiles, validated target, custom argv, live output, cancel, metrics,
  history, XML/text export. Root-only profiles are listed but blocked until the
  privileged path lands.
- Jobs: persisted metadata and JSONL output, one terminal event, history.
- Search: SQLite FTS5 over projects, tools and jobs; global by default, project
  filter available. No evidence/CVE content yet.
- Projects: Scratch plus create/list/select with a name and scope. Full project
  targets/evidence/reports stay in M2.
- Dashboard: recent jobs and quick actions for Terminal and Nmap.

## Non-goals

- WiFi, BLE, Metasploit, CVE pack, lab runner, reports/evidence bundles.
- Root Nmap profiles (`-sS`, `-O`, `-sU`); they are marked and disabled.
- Full project targets, findings, evidence and teaching exports.
- PTY root shell; the helper still has no generic run verb.

## Contracts

### Terminal

```ts
terminal_open(cols: number, rows: number): Promise<string>
terminal_write(sessionId: string, data: string): Promise<void>
terminal_resize(sessionId: string, cols: number, rows: number): Promise<void>
terminal_close(sessionId: string): Promise<void>
```

Event `terminal-event`:

```ts
{ sessionId: string, kind: "data" | "exit" | "error", data?: string, code?: number, message?: string }
```

`data` is base64-encoded PTY bytes. At most four sessions. The shell is
`$SHELL` when absolute, otherwise `/bin/bash`; it is never taken from a target
or a job argument. Closing a tab closes the PTY and reaps the child.

### Jobs

```ts
type JobStatus = "running" | "exited" | "cancelled" | "failed";
type JobRecord = {
  id: string;
  projectId: string;
  tool: string;
  args: string[];
  cwd: string | null;
  status: JobStatus;
  exitCode: number | null;
  startedAt: number;
  finishedAt: number | null;
  outputPath: string | null;
};
```

- `run_job({ spec, projectId? })` keeps the existing argv-only spec and returns
  the job id. The job is inserted as `running` before spawn.
- `cancel_job({ jobId })` keeps the existing SIGINT/SIGKILL behaviour and marks
  the job `cancelled`.
- `list_jobs({ projectId?, limit? })` returns newest first.
- `job_output({ jobId, tail? })` returns the JSONL text log.
- `export_job({ jobId, format: "xml" | "text" })` writes into the data reports
  directory and returns the absolute path. XML requires the job to have an XML
  output path.
- Each job writes one JSONL file under
  `$XDG_STATE_HOME/crucible/jobs/<id>.jsonl` (or `~/.local/state/...`).

### Search

```ts
type SearchHit = {
  kind: "project" | "tool" | "job";
  id: string;
  title: string;
  snippet: string;
  projectId: string | null;
};
search({ query, projectId?, limit? }): Promise<SearchHit[]>
search_reindex(): Promise<number>
```

SQLite FTS5. Queries are tokenised and quoted; punctuation cannot become FTS
syntax. Index only tools, projects and job metadata, not full job output.

### Projects

```ts
type Project = { id: string; name: string; scope: string; createdAt: number; updatedAt: number };
list_projects(): Promise<Project[]>
create_project({ name, scope }): Promise<Project>
set_active_project({ projectId }): Promise<Settings>
```

`Scratch` is seeded with id `scratch`. `active_project_id` is stored in
`settings.json`.

### Nmap

```ts
type NmapProfile = {
  id: string;
  name: string;
  description: string;
  rootRequired: boolean;
  args: string[];
};
type NmapPlan = {
  profileId: string;
  args: string[];
  outputPath: string;
  rootRequired: boolean;
  warning: string | null;
};
nmap_profiles(): Promise<NmapProfile[]>
nmap_plan({ profileId, target, extraArgs }): Promise<NmapPlan>
```

Target: one IPv4/IPv6 address, CIDR or hostname, 1–255 characters, no leading
`-`, no whitespace or control characters. Extra args are an argv array. Every
plan includes `-oX <outputPath>` so the job can export XML without a second
scan. Root-only profiles return `rootRequired: true` and the UI blocks Run.

## Storage schema

SQLite at `$XDG_DATA_HOME/crucible/crucible.sqlite3` (or
`~/.local/share/crucible/crucible.sqlite3`), WAL, foreign keys on.

```sql
projects(id TEXT PRIMARY KEY, name TEXT NOT NULL, scope TEXT NOT NULL,
         created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)
jobs(id TEXT PRIMARY KEY, project_id TEXT NOT NULL, tool TEXT NOT NULL,
     args_json TEXT NOT NULL, cwd TEXT, status TEXT NOT NULL,
     exit_code INTEGER, started_at INTEGER NOT NULL, finished_at INTEGER,
     output_path TEXT)
search_fts(kind, ref_id UNINDEXED, project_id UNINDEXED, title, body)
```

Migrations are idempotent. The database and job directory are private
(`0600`/`0700`).

## File ownership

Coordinator: `src-tauri/src/lib.rs`, `Cargo.toml`, `settings.rs`, `runner.rs`,
`src/App.tsx`, `src/platform/api.ts`, `scripts/guards.py`, CI.

Backend storage/jobs: `src-tauri/src/storage.rs`, `src-tauri/src/jobs.rs`,
`src-tauri/tests/storage.rs`.

Backend terminal: `src-tauri/src/terminal.rs`, `src-tauri/tests/terminal.rs`.

Backend Nmap: `src-tauri/src/nmap.rs`, `src-tauri/tests/nmap.rs`.

Frontend terminal: `src/pages/TerminalPage.tsx`, `src/pages/terminal.css`,
`src/platform/terminal.ts`, and the terminal hook in
`src/platform/effects.ts`.

Frontend Nmap: `src/pages/NmapPage.tsx`, `src/pages/nmap.css`,
`src/features/jobs/model.ts`, `src/platform/jobs.ts`.

Frontend search/projects/dashboard: `src/pages/ProjectsPage.tsx`,
`src/pages/HomePage.tsx`, `src/components/ProjectSwitcher.tsx`,
`src/components/CommandPalette.tsx`, `src/components/SearchResults.tsx`.

## Gate

- `scripts/test.sh` green and GitHub CI green.
- PTY test: open, write `printf`, read data, resize, close reaps the child.
- Storage test: projects, jobs, finish/cancel, FTS query, no FTS syntax errors.
- Nmap plan test: localhost accepted, bad target rejected, root profiles marked,
  XML path absolute.
- Real Nmap against localhost: live output, cancel mid-scan, export and parse
  XML, history shows the job.
- Search returns a tool, a project and a job.
- Screenshot of the real window with Terminal and Nmap.
- No PII, no comments in code, no fixed waits, no `useEffect` outside the named
  exception, no shell string in the runner or helper.

## Proof log

- Rust: 55 lib + 13 storage + 13 Nmap + 10 terminal + 6 jobs + 2 helper
  integration tests; clippy at zero warnings.
- Frontend: 45 Vitest tests (terminal tabs/paste, jobs model, safety, search mapping).
- Terminal: real production window, auto-opened PTY, `printf` round trip and
  screenshot `docs/screenshots/m1-terminal.png`.
- Nmap: real `nmap -sn 127.0.0.1`, job persisted, XML parsed, exit 0,
  screenshot `docs/screenshots/m1-nmap.png`; `export_job` XML/text tests.
- Search: FTS5 over projects, tools and jobs; punctuation-safe queries.
- Jobs: `JobLogSink` JSONL, SQLite status, cancellation preserved before signal.
- Projects: Scratch seeded; create/list/select; active project in settings.
- Gate: `scripts/test.sh` green; CI run `49287287228` green in 3m49s on
  commit `8b74cec`; CI runs the same script.
- `freezePrototype` is off: xterm 6 assigns a key enum at module load and WebKit
  rejects it when prototypes are frozen. Strict CSP and no remote content remain.
- Optimization/security pass: job history indexes, adaptive log tail
  (3.8 ms -> 0.06 ms at 8 MB), 64 KiB JSONL flush batching, React line batching,
  tree-kill terminal close, safe paste, private directory/symlink checks,
  backend Nmap policy, secret redaction in FTS, 32 MiB log quota and 512-char
  search cap. See `plan/limits.md`.
- Known gaps: root Nmap profiles are blocked; full project targets/evidence are
  M2; the Home Audit is M2.5; full output retention/delete is M2; terminal
  close/reopen automation is covered by PTY tests and the real screenshot, not
  a Playwright suite.
