# Sprint 04 — M2B CVE pack loader, first safe checks, Safety Mode gate

Status: done (gate-green; CI 49323641404 green on 4ea481c)
Mode: gate-driven; backend and content first, UI last

## Goal

Ship an embedded, validated CVE pack with five behavioral read-only HTTP
checks. The current Safety Mode is enforced in Rust before a socket opens; the
list and variants are filtered by mode; every check has vulnerable, patched and
ambiguous fixtures; results persist with redacted evidence; the UI is usable
without a terminal.

## Scope

- Declarative pack schema `crucible.cve-pack/v1`: pack metadata plus entries,
  variants and probe specifications. No Python, shell or arbitrary check code
  runs from content.
- Exactly two requests per variant: a baseline that proves the product and its
  protected state, then one probe. GET only, no redirects, no body, no userinfo,
  no DNS, bounded path/headers/response/time.
- Rust loader validates the embedded pack again at runtime: schema, version,
  dates, IDs, enums, CVSS, references, variant/mode consistency, warnings,
  matcher shape, banned paths (including percent-decoded forms) and request
  safety. A malformed pack never reaches a socket.
- Backend gate: `cve_pack` returns only entries and variants visible in the
  current mode; `cve_run` re-reads the mode and refuses a variant above it
  before opening a socket. A destructive variant requires a warning at load
  time; a single-flight gate prevents parallel checks.
- Five first entries: CVE-2017-7921 (Hikvision), CVE-2024-27198 (TeamCity),
  CVE-2023-51467 (Apache OFBiz, ping only), CVE-2024-1709 (ScreenConnect) and
  CVE-2021-41773 (Apache 2.4.49 path traversal). All safe and behavioral.
- Each entry has `fixtures/{vulnerable,patched,ambiguous}.json`; an integration
  test runs the real entry against each fixture through the real engine.
- Persistence: `cve_runs` table with entry, variant, target, mode used, variant
  mode, status, confidence, reason code, evidence JSON, timestamps and project.
  Five-hundred-row retention. Evidence contains statuses, content type, body
  SHA-256, byte count, condition labels and timing, never the body.
- UI: Toolbox → CVE Pack. Search and module/severity/KEV filters; entry detail;
  target form; per-variant run; result card with baseline/probe evidence;
  recent checks. References are inert text.
- Builder and guard: `scripts/cve_pack.py` plus
  `scripts/build_cve_pack.py --check|--write`; `scripts/guards.py` validates the
  source pack and index freshness, including a self-test with a bad pack.

## Non-goals

- HTTPS, SMB, RDP, ONVIF, RTSP, WiFi, BLE or MSF probes. M2B is HTTP only.
- Intrusive or destructive content in the shipped pack. The engine and UI
  support the modes; gating is proven with a test pack and a local listener.
- Pack download, update, Ed25519 signature, trust UI or remote content. The
  embedded pack is build-trusted; a signature/update channel is required before
  any downloaded pack is accepted (M4 distribution).
- M2.5 Home Audit scope guard, inventory, device identity or reports.
- Per-target consent, credential input, POST, shell, file upload or persistence.

## Contracts

### Pack

```ts
type CvePackView = {
  schema: string;
  packVersion: string;
  publishedAt: string;
  sourcesFetchedAt: string;
  license: string;
  entriesSha256: string;
  mode: SafetyMode;
  entries: CveEntry[];
};

type CveEntry = {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  cvss: { version: string; score: number; vector: string; source: string };
  kev: boolean;
  kevAdded: string | null;
  published: string;
  module: "lan" | "smb" | "rdp" | "wifi" | "ble" | "camera" | "web" | "msf";
  deviceClass: "router" | "camera" | "ble-audio" | "ble-lock" | "ci" | "web" | "smb" | "rdp" | "nas" | "wifi";
  affected: { vendor: string; product: string; versions: string; fixed: string | null };
  market: {
    wave: "widely-used" | "widely-used-catalog" | "current-kev" | "recent-candidates" | "legacy-kev" | "legacy-lab";
    installedBase: "very-high" | "high" | "medium-high" | "medium" | "low" | "niche";
    stillSupported: "true" | "false" | "partial";
    prevalence: string;
    prevalenceScore: number;
    qualityScore: number;
    rankScore: number;
  };
  evidence: "behavioral" | "behavioral-caveat" | "fingerprint" | "version-only" | "destructive-only";
  remediation: string;
  falsePositive: string;
  patchedControl: string;
  references: { type: string; url: string }[];
  variants: CveVariant[];
  fixtures: { vulnerable: string; patched: string; ambiguous: string };
};

type CveVariant = {
  id: string;
  title: string;
  mode: SafetyMode;
  kind: "http-baseline-diff";
  timeoutMs: number;
  maxRequests: 2;
  warning: string | null;
  description: string;
  notSent: string[];
  probe: {
    baseline: CveRequest;
    baselineExpect: CveMatcher;
    request: CveRequest;
    expect: CveMatcher;
    negative: CveMatcher;
  };
};

type CveRequest = { method: "GET"; path: string; headers: { name: string; value: string }[] };

type CveMatcher = {
  status: number[];
  contentTypeAny: string[];
  headersAny: string[];
  bodyAll: string[];
  bodyAny: string[];
  bodyNone: string[];
};
```

### Commands and results

```ts
cve_pack(): Promise<CvePackView>
cve_run(entryId: string, variantId: string, target: string): Promise<CveRunRecord>
cve_runs(limit?: number): Promise<CveRunRecord[]>

type CveRunRecord = {
  id: string;
  entryId: string;
  variantId: string;
  target: string;          // normalized IPv4[:port], no path or credentials
  mode: SafetyMode;        // global mode at run time
  variantMode: SafetyMode; // minimum mode for the variant
  status: "vulnerable" | "safe" | "unknown" | "error" | "skipped";
  confidence: "confirmed" | "likely" | "unknown";
  reason: string;          // stable code, never a target-controlled string
  evidence: {
    baselineStatus: number | null;
    probeStatus: number | null;
    contentType: string | null;
    bodySha256: string | null;
    bodyBytes: number | null;
    matched: string[];
    failed: string[];
    requestsSent: number;
    durationMs: number;
  };
  startedAt: number;
  finishedAt: number;
  projectId: string;
};
```

- `safe` requires `confidence: confirmed` and the probe matching a documented
  fixed behavior after the baseline matched the product's protected state.
  A timeout, WAF, unrecognized response or baseline mismatch is `unknown`.
- `vulnerable` requires the baseline to match and the probe to match the
  product-specific vulnerable behavior. A baseline that already matches the
  vulnerable behavior is `unknown`.
- Targets are IPv4 literals with an optional port. No URL, scheme, DNS,
  hostname, path, userinfo, whitespace or control character.
- Paths start with `/`, contain printable ASCII only, and cannot contain
  CR/LF, NUL, `%0d`, `%0a`, `%00` or known state-changing/exploit endpoints.
- Request headers are a validated allowlist shape, not a raw block. `Host`,
  `Connection`, `Content-Length`, `Transfer-Encoding`, `Proxy-Connection`,
  `Upgrade`, `TE` and `Trailer` are engine-owned and rejected in content.
- Response bodies are never stored or returned. Evidence stores only a SHA-256,
  byte count, statuses, content type and matcher labels.

## Proof

- `cve_pack` in Safe mode hides intrusive/destructive variants and entries;
  `filtered` is tested across all three modes with a synthetic pack.
- `cve_run` with a variant above the current mode returns before opening a
  socket; a fixture listener records zero connections. Destructive runs only in
  Destructive mode and requires a warning.
- Five real entries × three fixtures: vulnerable → `vulnerable/confirmed`,
  patched → `safe/confirmed`, ambiguous → `unknown/unknown`.
- Engine tests: HTTP only, no redirects, target validation, path/header
  injection rejection, body cap, timeout, malformed response, single-flight
  gate.
- Storage: roundtrip, retention, evidence size and bad row handling.
- Guard self-test rejects a pack with a destructive variant without warning,
  a missing fixture, a bad matcher and an unsafe path; `--check` fails when the
  index is stale.
- `scripts/test.sh` green; CI 49323641404 green in 3m12s on `4ea481c`; real
  screenshot of Toolbox → CVE Pack and a local fixture result.

## Proof log

- `scripts/test.sh`: guards, guards self-test, ESLint, 129 Vitest tests, Rust
  fmt/clippy, 168 Rust tests and the Lean model pass.
- Entry fixtures: five entries × vulnerable/patched/ambiguous. Vulnerable is
  `vulnerable/confirmed`, patched is `safe/confirmed`, ambiguous is
  `unknown/unknown`; every run records two requests and a body SHA-256.
- Gate: `intrusive` and `destructive` variants called in Safe mode, and a
  destructive variant called in Intrusive mode, return an error with zero
  connections on the fixture listener. Safe/Intrusive/Destructive runs in their
  allowed modes each add exactly two connections.
- Engine: no redirect follow (two connections), timeout and oversized response
  are `unknown`, baseline mismatch stops before the probe, baseline already
  exposed is `unknown`, malformed HTTP is `unknown`, a 403/WAF probe is not
  `safe`, negative control is `safe/confirmed`. A response truncated before its
  declared Content-Length or chunked terminator is `unknown`; a complete chunked
  body is decoded before matching.
- Audit fixes: percent-decoded paths are checked against the banned endpoint
  list; a complete negative response must also carry the product marker where
  the status alone is ambiguous; evidence only carries probe body metadata after
  the probe succeeds; lowering Safety Mode between baseline and probe returns
  `skipped/mode_changed` after one request; the pack refresh is sequenced and
  hides the old pack before reloading.
- Pack: the builder `--check` rejects a stale index; the guard self-test copies
  the real pack, edits one entry and requires a stale-index error. The Rust loader
  rejects duplicate IDs, a future minimum app version, destructive without a
  warning, a warning on a non-destructive variant, POST, CRLF/state-changing
  paths, engine-owned headers, empty matchers, bad statuses, userinfo URLs and
  fixture traversal.
- Storage: roundtrip, ordering, 500-row retention, invalid evidence and unknown
  project rejection.
- Real window: `docs/screenshots/m2b-cve.png` (1440×1600, local loopback fixture,
  no household data). The result card shown was produced by the same engine
  against `content/cve-pack/fixtures/CVE-2017-7921/vulnerable.json` and stored in
  local history for the capture; the body hash is the fixture body hash.

## Decisions

- Content is declarative HTTP, not Python scripts. This keeps arbitrary code out
  of the pack and makes the [baseline → probe → expect/negative] contract
  reviewable by the loader.
- The embedded pack is build-trusted. The builder records a digest; the Rust
  loader validates semantics. A downloaded pack is refused until a signature,
  digest and explicit update flow exists.
- The first pack contains safe behavioral entries only. The engine, UI and mode
  gate support intrusive/destructive variants and are tested with a synthetic
  pack; shipping such content needs reviewed fixtures and warnings.
- Checks are single-flight. A mode change applies to new checks; an in-flight
  check is bounded by two short HTTP requests and cannot be destructive in this
  pack.

## Residual

- HTTPS, SMB, RDP, ONVIF, RTSP, WiFi, BLE and MSF probes are not implemented.
- Signed pack updates, download and trust UI are deferred.
- The UI screenshot uses a seeded history row for a deterministic capture; the
  live run form is exercised by the backend tests and is available in the app.
- The CVE page resets the main scroll position on navigation; this fixed a
  pre-existing issue where switching pages kept the previous scroll offset.

## Notes

M2B shows the evidence model on safe checks only. Intrusive/destructive content
needs reviewed fixtures and a dedicated audit before shipping. The Home Network
Audit (M2.5) reuses this loader and adds the RFC1918 scope guard, device
inventory and report.
