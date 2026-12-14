# Sprint 03 — M2A local network, Nuclei, SearchSploit/Arsenal

Status: done (security audit follow-up tracked)
Mode: gate-driven, parallel backend modules, coordinator-owned shell

## Goal

Turn the M1 workbench into a small assessment loop: discover hosts on one
authorized private subnet, run Nuclei against one target and parse JSONL
findings, search the local SearchSploit database, and import a reviewed entry
into Arsenal.

## Scope

- Local network: user-entered private IPv4 CIDR (`/24` or narrower), `nmap -sn`
  discovery with an XML parser, `/proc/net/arp` merge, host inventory (IP, MAC,
  hostname, vendor/notes when known).
- Nuclei: one target, severity filter, argv plan, JSONL parser with stable
  finding fields, evidence and export text; no template manager yet.
- SearchSploit/Arsenal: read-only `searchsploit --json` query parser; Arsenal
  JSON store in the data directory; validated import of one result; atomic
  writes, 0600.
- UI: Local Network and Nuclei pages under Toolbox; Arsenal/SearchSploit page
  under Toolbox; command palette entries.

## Non-goals

- CVE pack loader and content entries (M2B).
- Full device fingerprinting/ONVIF/UPnP/OS detection; M2A is discovery + basic
  inventory.
- Nuclei template manager, downloads, remote updates, or full library.
- WiFi, BLE, Metasploit, lab runner.
- Destructive network probes.

## Contracts

### Local network

```ts
type LanHost = { ip: string; mac: string | null; hostname: string | null; vendor: string | null; sources: string[] };
type LanReport = { subnet: string; hosts: LanHost[]; notes: string[] };
lan_discover(subnet: string): Promise<LanReport>
```

- IPv4 RFC1918 only; `/24` or narrower; gateway/network/broadcast allowed but
  labeled.
- Runs `nmap -sn -n -oX - <subnet>` with a bounded patience; never a public
  range, hostname list, or `--script`.
- Parses Nmap XML defensively; merges `/proc/net/arp` entries on-link.
- Tests use XML/ARP fixtures; no live external scan in CI.

### Nuclei

```ts
type NucleiFinding = {
  templateId: string;
  name: string;
  severity: "info" | "low" | "medium" | "high" | "critical" | "unknown";
  host: string;
  matchedAt: string;
  description: string;
  reference: string[];
  timestamp: string;
};
type NucleiPlan = { args: string[]; target: string };
nuclei_plan(target: string, severities: string[]): Promise<NucleiPlan>
nuclei_parse_jsonl(text: string): Promise<NucleiFinding[]>
```

- Target: http(s) URL or host/IP, no whitespace/control, max 2048 chars.
- Severities: subset of info/low/medium/high/critical; default all.
- Args are argv-only: `-jsonl -silent -severity <csv> -u <target>`; no shell.
- Parser tolerates malformed lines, caps input and field lengths, ignores
  duplicate template/host/matched-at triples, returns newest first.

### SearchSploit / Arsenal

```ts
type ExploitSearchHit = { id: string; title: string; path: string; type: string; platform: string; date: string; cve: string[] };
type ArsenalEntry = { id: string; title: string; path: string; source: string; cve: string[]; importedAt: number; notes: string };
arsenal_search(query: string): Promise<ExploitSearchHit[]>
arsenal_list(): Promise<ArsenalEntry[]>
arsenal_import(hit: ExploitSearchHit): Promise<ArsenalEntry>
```

- Search runs `searchsploit --json <query>` argv-only; tests use a JSON fixture.
- Arsenal is `$XDG_DATA_HOME/crucible/arsenal.json`, private 0600, atomic
  temp+rename; import validates fields and dedupes by path.
- No exploit source execution in M2A.

## File ownership

Coordinator: `src-tauri/src/lib.rs`, `Cargo.toml`, `src/App.tsx`,
`src/platform/api.ts`, `scripts/guards.py`, CI, docs.

Backend LAN: `src-tauri/src/lan.rs`, `src-tauri/tests/lan.rs`.
Backend Nuclei: `src-tauri/src/nuclei.rs`, `src-tauri/tests/nuclei.rs`.
Backend Arsenal: `src-tauri/src/arsenal.rs`, `src-tauri/tests/arsenal.rs`.

Frontend LAN/Nuclei: `src/pages/LocalNetworkPage.tsx`,
`src/pages/NucleiPage.tsx`, `src/pages/lan-nuclei.css`.
Frontend Arsenal: `src/pages/ArsenalPage.tsx`, `src/pages/arsenal.css`.

## Gate

- `scripts/test.sh` green and GitHub CI green.
- LAN fixture parser tests; public/invalid subnet rejected before a job.
- Nuclei JSONL fixture with malformed line, duplicates and severity filter.
- SearchSploit JSON fixture; Arsenal import validates/dedupes and writes 0600.
- Real Nmap discovery of `127.0.0.1` (or a loopback fixture) and real
  SearchSploit only if installed; otherwise explicit skip with reason.
- Screenshots of the real window with Local Network and Nuclei/Arsenal.
- No external scan in CI; no PII; no shell; no fixed sleeps.

## Proof log

- Rust: 57 lib + 10 Arsenal + 10 LAN + 15 Nuclei + 13 Nmap + 13 storage +
  10 terminal + 6 jobs + 2 helper integration tests; clippy zero warnings.
- Frontend: 106 Vitest tests (LAN/Nuclei/Arsenal models and existing suites).
- LAN: real `nmap -sn` against `127.0.0.1/32` returned one host; production
  screenshot `docs/screenshots/m2a-lan.png`.
- Nuclei: target/severity argv plan tests; JSONL fixture with malformed,
  duplicate and capped lines; page screenshot `docs/screenshots/m2a-nuclei.png`.
- SearchSploit/Arsenal: JSON fixture parse, import validation/dedupe, atomic
  0600 store; page screenshot `docs/screenshots/m2a-arsenal.png`.
- No live external scan in tests. Nuclei and SearchSploit are absent on the
  reference host; their execution paths are covered by plans/parsers and error
  states, not by a live binary.
- `scripts/test.sh` green; CI run `49300960771` green in 3m47s on commit
  `8cacde3`; CI runs the same gate.
- Audit follow-up: Nuclei findings now come from raw `<job>.stdout`, not the
  event JSONL; URL userinfo is rejected; `run_job` validates Nuclei plan flags
  and adds `-no-interactsh`/`-disable-update-check`; LAN rejects DTD entities,
  limits XML nodes and filters hosts outside the authorized subnet; Arsenal
  bounds `imported_at` and the shell has a page ErrorBoundary.
