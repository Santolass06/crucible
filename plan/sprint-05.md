# Sprint 05 — M2.5 Home Network Audit (thin slice)

Status: done (gate-green; CI 49343671569 green on a9ce011)
Mode: gate-driven; backend and content first, UI last

## Goal

Ship the Safe thin slice of the Home Network Audit: a project-scoped preset that
validates one RFC1918 subnet, discovers and deduplicates devices, fingerprints
HTTP/RTSP/UPnP, runs only matching curated checks, records findings with
evidence and remediation, and writes a redacted Markdown or JSON report. The
audit level is bounded by the global Safety Mode; there is no new mode, no
attack-all, no credential attempt, and no configuration change.

## Scope

- Scope guard in one place. `audit_scope` reports up, carrier, RFC1918,
  `/24`-or-narrower IPv4 interfaces and the default gateway. `audit_start` and
  `audit_scan` re-read the interface, subnet and gateway. Loopback, public,
  CGNAT, link-local, multicast, VPN/tunnel and virtual interfaces are rejected.
  The gateway must be a usable host inside the subnet. A subnet wider than `/24`
  is rejected. A user-entered IP list is not accepted.
- Ownership attestation is required once per audit and stored with timestamp,
  app version and pack version. It is a scope declaration, not per-action
  consent; it unlocks nothing.
- Audit level is `safe`, `intrusive` or `destructive`, with the global Safety
  Mode as the ceiling. This build accepts `safe` only; intrusive and destructive
  options are visible but disabled with the reason, and the backend refuses them.
- Discovery uses `nmap -sn -n`, the ARP/neighbour table, the gateway and the
  audit host. Candidates are deduplicated by non-randomized MAC first, then by
  IP; a randomized MAC is never identity. The gateway is marked critical; the
  audit host is inventoried but never checked.
- Review step: the inventory is shown before any fingerprint/check. Unknown
  devices stay passive unless the user selects them. Gateway and known devices
  are preselected; "Select all except host" is explicit.
- Fingerprint families: bounded HTTP GET (title, Server, content-type), RTSP
  `OPTIONS` (Server and authentication challenge), and one SSDP `M-SEARCH` with
  an in-scope UPnP description (friendly name, manufacturer, model, WAN
  service). TCP connect checks cover 23 and 445. Fragile devices are marked and
  use the same one-request-per-protocol path.
- Four home entries, two cameras and two routers:
  - CVE-2017-7921 Hikvision (existing);
  - CVE-2025-34065 AVTECH `/nobody` capability read;
  - CVE-2018-10561 Dasan GPON `?images` bypass;
  - CVE-2024-3080 ASUS traversal-prefix wizard bypass.
  Each has vulnerable, patched and ambiguous fixtures. The embedded pack now has
  eight entries; the existing matrix test runs all eight through all three
  fixtures. The pack schema also accepts CVSS 4.0 and optional `audit`
  fingerprint metadata.
- Checks run only when device class and `audit.fingerprintAny` match. Only safe
  variants are selected in a safe audit. The existing CVE engine is reused:
  baseline + probe, GET only, no redirects, no body storage, live Safety Mode
  recheck. A timeout, WAF, unsupported path or ambiguous banner stays unknown.
- Config findings: Telnet open (medium), UPnP WAN mapping advertised (medium),
  and plaintext HTTP management page (low). Each is a direct observation with a
  remediation; none is a CVE claim.
- Persistence: schema v3 adds `audits`, `audit_devices`, `audit_observations`,
  `audit_checks`, `audit_findings` and `audit_events`, with cascading delete and
  unique finding keys. Reports are written under the private reports directory
  with `0600`, unique names, and no overwrite.
- UI: Toolbox → Home audit. Scope, level, attestation, discovery, review,
  findings, inventory, check table, report controls, recent audits and delete.
  A command-palette action opens the same page.
- Report: Markdown and JSON with scope, both levels, attestation timestamp,
  status, summary, findings, devices, observations, checks, coverage and limits.
  The share export omits MAC, hostname and UPnP friendly names; the local report
  keeps them. The report is written locally and never uploaded.

## Non-goals

- Intrusive or destructive variants, default-credential attempts, per-device
  intrusive opt-in, destructive spare-device proofs.
- mDNS discovery, TLS certificate inspection, ONVIF `GetDeviceInformation`, SMB
  OS discovery, SMBv1 checks, a full port sweep, or `-T4` on fragile devices.
- Retest lineage, audit search indexing, `jobs.audit_id`/`audit_stage`, a Lean
  state-machine model with a differential test, mutation testing, or a link-loss
  integration test that removes the route mid-scan. Unit-level scope/link tests
  and partial-evidence behaviour are present.
- Signed pack download/update, downloaded home-audit content, a second content
  format, or auto-import of Nuclei templates.
- IPv6, multiple VLANs, DHCP/router imports, internet exposure, continuous
  monitoring, or cloud lookup.

## Contracts

### Scope

```ts
audit_scope(): Promise<{ candidates: ScopeCandidate[]; notes: string[] }>
audit_start(projectId, subnet, level, attestation): Promise<AuditRecord>
audit_scan(auditId, deviceIds): Promise<AuditRecord>
audit_get(auditId): Promise<AuditRecord>
audit_list(projectId?, limit?): Promise<AuditSummary[]>
audit_delete(auditId): Promise<void>
audit_report(auditId, "markdown" | "json", redacted): Promise<AuditReport>
```

- `subnet` is one RFC1918 CIDR, `/24` to `/32`; the backend resolves the
  interface from the live host, never from a user-supplied interface or IP list.
- `attestation` must be `true`; the audit stores only the timestamp, not a copy
  of the attestation text.
- `level` must be at or below the global Safety Mode. `audit_scan` re-checks the
  live mode and resolves the scope again; a changed interface or gateway aborts
  with `aborted-scope` and keeps prior rows.
- `deviceIds` must belong to the audit, be in scope, and be non-empty. The audit
  host can be inventoried but is never fingerprinted or checked.
- `audit_report` writes a new file with `create_new` and `0600`; the share export
  redacts identifiers at report-build time, not only in the UI.

### Audit record

`AuditRecord` carries id, project, interface, subnet, gateway, level, global
mode at start/end, status, abort reason, attestation timestamp, pack/app version,
timestamps, devices, observations, checks, findings and events. Device rows carry
IP, optional MAC and randomized flag, OUI prefix, hostname, class, vendor/model/
firmware, identity confidence, gateway/self/critical/spare/intrusive/fragile/
included flags and timestamps. Finding rows carry source key, optional entry/CVE,
category, severity, confidence, status, title, evidence, remediation, exposure,
KEV, first/last seen and optional retest reference.

## Proof

- Gate: `scripts/test.sh` green: guards self-test, ESLint, Vitest, build, Rust
  fmt/clippy/test, Lean model. **196 Rust + 133 frontend tests**.
- CI: run 49343671569 green in 3m11s on `a9ce011`.
- Content: eight entries × vulnerable/patched/ambiguous fixtures:
  `every_curated_entry_classifies_vulnerable_patched_and_ambiguous_fixtures`.
  The four new home entries cover a camera read, a camera capability read, a
  router query bypass and a router traversal-prefix bypass.
- Scope: `only_private_narrow_non_loopback_interfaces_are_valid`,
  `a_gateway_outside_the_subnet_invalidates_the_candidate`,
  `contains_excludes_network_and_broadcast_for_normal_prefixes`,
  `audits_only_accept_private_narrow_scopes_and_contained_gateways`,
  `audit_rows_require_known_devices_and_valid_ids`.
- Dedup/identity: `randomized_macs_are_not_identity`,
  `device_ids_are_stable_and_scoped_to_the_audit`.
- Fingerprint parsers: `extracts_and_sanitizes_html_titles`,
  `parses_http_and_chunked_responses`, `parses_rtsp_options_response`,
  `parses_ssdp_and_rejects_off_link_locations`,
  `parses_upnp_description_and_detects_wan_mapping`,
  `http_get_reads_from_a_local_listener`.
- Checks/findings: `matching_entries_require_class_and_fingerprint`,
  `safe_audits_never_select_intrusive_or_destructive_variants`,
  `a_matching_fingerprint_runs_the_curated_check_and_creates_a_finding`
  (local Hikvision-shaped listener: baseline 401, probe 200, finding confirmed).
- Report: `share_markdown_redacts_identifiers_and_local_keeps_them`,
  `json_report_carries_findings_and_redacts_identifiers`,
  `report_files_are_written_private` (mode `0600`).
- Persistence: `audit_rows_round_trip_and_cascade_on_delete`,
  `audit_rows_require_known_devices_and_valid_ids`,
  `the_audit_gate_is_single_flight`.
- Real app: synthetic root network namespace with `lan0` 10.42.0.1/24, a second
  `lan1` 10.42.0.2/24, default gateway 10.42.0.254, and
  `scripts/audit_fixture.py` on 10.42.0.2:80. The real Tauri window ran:
  scope → attestation → discovery → review → safe scan → findings → report.
  **3 devices discovered, 2 included, 1 curated check, 2 findings, 4
  observations, start-to-finish 12.1 s.** No out-of-scope target was contacted.
- Screenshots: `docs/screenshots/m2.5-audit-scope.png` and
  `docs/screenshots/m2.5-audit.png` (1500×1800, synthetic /24, Scratch project).
- Report: `docs/proof/m2.5-audit-report.md` (share export, redacted; 0600 when
  generated, 6 `[redacted]` identifier fields, no MAC or hostname values).

## Residual

- No mDNS discovery, TLS certificate inspection, ONVIF GetDeviceInformation,
  SMB OS discovery or SMBv1 check. HTTP and UPnP cover the thin slice; the full
  M2.5 adds the rest.
- No audit search indexing (`audit`/`device`/`finding` kinds), no
  `jobs.audit_id`/`audit_stage`, no retest lineage, no report immutability switch.
- No Lean audit state machine, differential model, mutation run or route-removal
  integration test. `link_changes_detected` covers the comparison, and the scan
  checks before each batch and after the run; partial rows are kept on abort.
- Rate limiting is structural: at most two device tasks, one stream per host,
  bounded ports and timeouts. There is no timestamped token-bucket test yet.
- The gateway is added from the default route even when it is unresponsive; the
  report shows it as included with zero checks. That is honest coverage, not a
  finding.
- OUI is only the MAC prefix; there is no IEEE OUI database. Vendor/model come
  from Nmap, UPnP or the HTTP title, and identity confidence stays unknown when
  those signals are absent.
- `ip` must be a trusted root-owned binary. In a rootless user namespace that
  maps host root to nobody, scope detection reports `ip` as untrusted; the proof
  run used a root network namespace and ran the app as the normal user.
- The 4-home-entry wave is complete for the thin slice; the full M2.5 still
  needs ONVIF/RTSP/SMB fingerprints, 8–12 entries, intrusive variants and the
  complete fixture matrix.
