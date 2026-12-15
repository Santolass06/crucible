# Sprint 06 — M2.5 Home Network Audit completion

Status: done (gate-green; CI 49378818239 green on 679544f)
Mode: gate-driven; backend and content first, UI last

## Goal

Complete the Home Network Audit started as a Safe thin slice in Sprint 05.
A user can run a Safe or Intrusive audit on one RFC1918 /24-or-narrower subnet,
see richer device fingerprints (mDNS, TLS, ONVIF, SMB), review and opt devices
into reviewed intrusive variants, generate redacted Markdown/JSON reports,
create a linked retest that updates finding status, find audit records through
search, and see audit stages in the job history. The backend enforces the audit
level ceiling, per-device intrusive opt-in, link-loss cancellation, scope guard
and live Safety Mode recheck before any probe opens a socket.

## Scope

- Fingerprints: one bounded mDNS PTR query (service and hostname discovery),
  TLS subject/issuer on 443/8443 via trusted `openssl s_client` when reachable,
  ONVIF WS-Discovery (one multicast probe plus a per-device unicast fallback)
  and one `GetDeviceInformation`, RTSP anonymous metadata finding, SMB2/SMB1
  negotiate plus optional Nmap `smb-os-discovery`, and TCP connect checks for
  23/443/445/554/8000/8080/8443/8554. All responses are bounded; off-link
  ONVIF XAddrs are rejected; XML DTD entity declarations are rejected.
- Content: the pack grows from 8 to 12 entries, with 8 home entries (4 cameras,
  4 routers). New entries: CVE-2020-25078 (D-Link DCS-2530L/2670L password
  disclosure, KEV), CVE-2024-35341 (Anpviz configuration download, Safe probe
  `/ConfigFile.ini` plus an Intrusive probe `/config.xml`), CVE-2020-36963
  (Intelbras RF 301K configuration download), CVE-2020-35391 (Tenda N300 F3
  configuration information disclosure). Every entry has vulnerable, patched
  and ambiguous fixtures; the fixture matrix runs every variant.
- Levels: Safe and Intrusive are shipped. `audit_start` and `audit_scan` accept
  Intrusive only when the global Safety Mode is at least Intrusive. Intrusive
  variants run only on devices explicitly marked by the user in Review.
  `Destructive` is refused because no reviewed destructive content is shipped.
  The audit level is always lower than or equal to the global mode; lowering the
  mode between start and scan aborts with `aborted-scope`.
- Retest: `audit_retest` creates a new audit in Review (`retest_of` points to the
  source) in the same project after re-resolving scope and requiring its own
  attestation. Device selection is copied by stable identity (non-randomized
  MAC first, else IP). After a completed retest scan, reproduced findings keep
  the earlier finding open and missing findings become `resolved`; new findings
  carry `retest_of`. Events are recorded in both audits and an aborted/failed
  scan never resolves earlier findings.
- Search and jobs: schema v4 adds `audits.retest_of`, `jobs.audit_id` and
  `jobs.audit_stage`. Search indexes `audit`, `device` and `finding` kinds
  (display name, vendor, model, class, CVE, title, remediation; never MAC, OUI
  or serial). Deleting an audit deletes its search documents. Discovery and
  scan stages are recorded as `crucible-audit` jobs with private 0600 output.
- Reports: Markdown and JSON include retest lineage, finding status and retest
  references, new fingerprint coverage and limits. Share exports redact MAC,
  OUI, hostname, UPnP friendly names, ONVIF serials, TLS subjects/issuers,
  ONVIF scopes and SMB computer/workgroup names at build time; local reports
  keep them.
- Link loss: every scan starts `ip monitor link route`; a carrier or default
  route change sets a shared cancellation flag, stops new probes at the next
  request boundary, discards the interrupted batch, keeps earlier batches,
  marks `aborted-link-lost` and never auto-resumes. Reading `/proc/net/route`
  no longer falls back to the old gateway when the default route disappears.
- Lean and differential: `proofs/AuditModel.lean` proves the scope policy, the
  terminal-absorbing audit status machine and the variant gate. The Rust test
  `the_lean_audit_model_agrees_with_the_rust_policy` runs `lean --run` and
  compares 780 truth-table lines with `scope_policy_allows`, `usable_host`,
  `advance_status` and `variant_permitted`; `model_vectors_are_non_empty_and_include_the_proven_cases`
  checks the vectors. `scripts/test.sh` runs the differential when Lean is
  installed; CI does not install Lean yet and keeps the explicit skip.
- UI: Toolbox → Home audit now enables the Intrusive level when the global mode
  allows it, shows an Intrusive opt-in checkbox per device in Review, labels the
  run button by level, shows resolved/retest badges and lineage, offers a
  retest panel with its own attestation checkbox, and shows Retest badges in
  history. Search palette results for audit/device/finding open the selected
  audit.

## Non-goals

- Destructive home-audit content, default-credential attempts, configuration
  changes, firmware upload, shells or streams on real devices.
- Full IEEE OUI database, IPv6, multiple VLANs/subnets, DHCP/router imports,
  cloud lookup, continuous monitoring, signed pack download/update, a second
  content format, or auto-import of Nuclei templates.
- A complete traffic-shaping token-bucket scheduler beyond bounded concurrency,
  bounded ports/timeouts and one stream per host; timestamped bucket tests
  remain a follow-up.

## Contracts

```ts
audit_scope(): Promise<AuditScopeView>
audit_start(projectId, subnet, level, attestation): Promise<AuditRecord>
audit_scan(auditId, deviceIds, intrusiveDeviceIds?: string[]): Promise<AuditRecord>
audit_retest(auditId, attestation): Promise<AuditRecord>
audit_get(auditId): Promise<AuditRecord>
audit_list(projectId?, limit?): Promise<AuditSummary[]>
audit_delete(auditId): Promise<void>
audit_report(auditId, "markdown" | "json", redacted): Promise<AuditReport>
```

- `intrusiveDeviceIds` must be a subset of `deviceIds`, requires audit level
  Intrusive, never includes the audit host, and is ignored for Safe audits.
- `level` is Safe or Intrusive; Destructive is refused until reviewed content
  exists. The live global Safety Mode is the ceiling for both start and scan.
- `audit_retest` requires attestation, refuses a changed interface/gateway or a
  level above the current global mode, and stores `retestOf` on the new audit.
- `audit_report` writes a new `0600` file with `create_new`; redaction happens
  at report-build time.

## Proof

- Gate: `scripts/test.sh` green: guards self-test, ESLint `--max-warnings 0`,
  Vitest, Vite build, Rust fmt, clippy `-D warnings`, Rust tests, Lean models.
  **241 Rust + 136 frontend = 377 tests**.
- Lean: `proofs/AuditModel.lean` typechecks; `scripts/models.sh` reports
  `models: ok via lean`; `lean --run proofs/AuditModel.lean` prints 780 lines
  matching the Rust policy functions.
- Content: twelve entries; `every_curated_entry_classifies_vulnerable_patched_and_ambiguous_fixtures`
  runs all entries and all variants (including the Anpviz intrusive variant)
  through vulnerable/patched/ambiguous fixtures with evidence hashes and no
  body marker leakage.
- Scope/level/variant: `matching_entries_require_class_and_fingerprint`,
  `safe_audits_never_select_intrusive_or_destructive_variants`,
  `intrusive_variants_require_an_intrusive_audit_and_per_device_opt_in`,
  `only_private_narrow_non_loopback_interfaces_are_valid`,
  `a_gateway_outside_the_subnet_invalidates_the_candidate`,
  `contains_excludes_network_and_broadcast_for_normal_prefixes`.
- Fingerprints: mDNS parser tests (`parses_ptr_srv_a_with_compression_and_merges`,
  `rejects_truncated_packets_and_pointer_loops`,
  `ignores_out_of_scope_a_records`), ONVIF tests
  (`ws_discovery_parses_namespaced_xaddrs_and_filters_off_link`,
  `probe_exposes_device_information_from_local_listener`,
  `probe_reports_auth_required_and_rejects_out_of_scope`), SMB tests
  (`parses_smb2_negotiate_responses_with_and_without_netbios_header`,
  `parses_smb1_negotiate_responses_with_and_without_netbios_header`,
  `parses_nmap_smb_os_discovery_xml_elements`,
  `rejects_xxe_doctype_subsets_and_oversized_xml`), TLS parser test
  `parses_self_signed_and_ca_signed_tls_output`.
- Retest/search/jobs: `retest_audits_link_to_the_source_audit_and_keep_finding_history`,
  `retest_reconciliation_resolves_missing_and_keeps_reproduced_findings`,
  `audit_search_indexes_audit_device_and_finding_without_identifiers`,
  `job_records_carry_audit_id_and_stage`,
  `audit_stage_jobs_keep_private_output_and_link_to_the_audit`.
- Report redaction: `share_markdown_redacts_identifiers_and_local_keeps_them`,
  `json_report_carries_findings_and_redacts_identifiers` cover MAC, hostname,
  friendly name, serial, TLS subject and SMB computer name.
- Link loss: `link_changes_detected`, `a_raised_cancellation_flag_aborts_the_scan_loop`,
  `a_monitor_handles_a_missing_binary_without_panicking`, plus the real netns
  route-removal proof recorded below.
- Real app: release binary driven in a headless Sway 1500x1800 output inside a
  synthetic root network namespace `10.60.0.0/24` (`lan0` 10.60.0.1/24, `lan1`
  10.60.0.2/24 with aliases 10.60.0.3 and 10.60.0.254, default gateway
  10.60.0.254). Fixtures: Hikvision on 10.60.0.2:80, Anpviz on 10.60.0.3
  (HTTP 80 with Server gSOAP/2.8, self-signed HTTPS 8443, RTSP 8554, ONVIF UDP
  3702 plus SOAP GetDeviceInformation) and a router fixture on 10.60.0.254
  (HTTP 80, self-signed HTTPS 8443). No out-of-scope address was contacted.
  - **Audit 1 (Intrusive level, 4 devices, 3 included):** 2 checks, 9 findings
    (1 critical, 1 high, 7 low), 32 observations. Hikvision
    `CVE-2017-7921/device-info-read` (Safe) and Anpviz
    `CVE-2024-35341/config-ini-read` (Safe) both matched vulnerable behavior
    because the Anpviz device was not yet marked Intrusive; this is the
    per-device opt-in path working. Findings cover both CVEs plus plaintext
    HTTP (3), self-signed TLS (2), anonymous ONVIF and anonymous RTSP.
    Fingerprints include TLS subject/issuer, RTSP `OPTIONS`, ONVIF WS-Discovery
    and `GetDeviceInformation` with serial/firmware observations. Share report:
    9904 bytes, mode `0600`, 8 `[redacted]` fields, no fixture serial,
    certificate CN, hostname or MAC. Artifact
    `docs/proof/sprint-06-audit-report.md`.
  - **Retest:** Hikvision fixture was switched to patched (`deviceInfo` with the
    legacy auth parameter returns 401). The UI created a linked retest audit in
    Review, the test marked the Anpviz device Intrusive, and the scan produced
    2 checks and 8 findings. Hikvision `CVE-2017-7921/device-info-read` returned
    `safe`/`fixed_behavior`; Anpviz `CVE-2024-35341/config-xml-export` ran in
    Intrusive mode and returned `vulnerable`. The earlier audit's Hikvision
    critical finding became `resolved`; the other 8 reproduced findings were
    linked with `retest_of`; both audits recorded `retest_completed`
    (`reproduced: 8, resolved: 1`). Share report: 9304 bytes, mode `0600`,
    `Retest of: audit-...`, status and retest references included. Artifact
    `docs/proof/sprint-06-retest-report.md`.
  - **Link loss:** a new Safe audit selected 3 devices and started scanning;
    1.52 s later the default route was removed with `ip route del default`
    inside the namespace while the second batch was in its delayed Anpviz
    fingerprints. `ip monitor link route` cancelled the scan: status
    `aborted-link-lost`, event `link_lost`, the scan job is `cancelled`, batch 2
    was discarded, and batch 1 evidence was kept (1 Hikvision check `safe` plus
    3 config findings for gateway and Hikvision). No automatic resume occurred.
  - Screenshots: `docs/screenshots/m2.5-intrusive-review.png` (retest review
    with per-device Intrusive opt-in), `docs/screenshots/m2.5-audit-findings.png`
    (findings and observations), `docs/screenshots/m2.5-retest-results.png`
    (retest results), `docs/screenshots/m2.5-retest-resolved.png` (earlier
    audit showing the resolved finding) and `docs/screenshots/m2.5-link-loss.png`
    (aborted link-loss banner and partial evidence). All are the 1500x1800
    synthetic namespace, Scratch project, no PII.
  - A final small fix was added after this run: `audit_retest` now also records
    the retest discovery job (the run above recorded discovery, scan and retest
    scan jobs). Unit test `audit_stage_jobs_keep_private_output_and_link_to_the_audit`
    and the full gate cover it.
  - The later startup proof against an old pre-Sprint-06 database directory
    found a migration bug after the gate and CI were green: schema v3 to v4
    created `jobs_audit_idx` before `audit_id` existed, so the release app
    aborted at setup. `migrate` now adds the columns before creating the index,
    and `schema_v3_database_migrates_to_v4_without_losing_rows` seeds a v3
    jobs/audits database, upgrades it, checks the existing rows and v4 version,
    and inserts a new audit-linked job. The startup proof then passed on that
    same old database directory. The post-Sprint-06 proof in `plan/limits.md`
    records this.
- CI: recorded below after the final push.

## Residual

- Destructive content, default-credential attempts and the complete token-bucket
  timing test remain out of scope (owner decision Q3 still open).
- Lean is not installed in CI; CI runs the explicit `models: SKIP` while local
  gate runs the model and differential test.
- `ip monitor link route` falls back to batch-boundary checks if the trusted
  `ip` binary is unavailable; the monitor does not retry after it exits.
- Nmap `smb-os-discovery` requires the NSE script; when missing the SMB
  negotiate result is still kept and the note is recorded.
- No full IEEE OUI database; vendor/model comes from Nmap, mDNS, SSDP, HTTP,
  ONVIF and TLS observations.
- A device that disappears after discovery is not re-added; an unresponsive
  gateway remains listed with zero checks when it does not respond.
- Mutation testing: `cargo mutants 27.1.0 --in-place --in-diff` was attempted on
  the 795-mutant diff. Each mutant recompiles the Tauri crate (39-176 s in the
  observed sample), so even a targeted 27-mutant subset did not finish in 15
  minutes and was interrupted. The partial log recorded two link-monitor
  survivors (`LinkMonitor::start -> None` and `Drop -> ()`) and one policy
  timeout; both link survivors are now killed by
  `a_monitor_handles_a_missing_binary_without_panicking` (when trusted `ip`
  exists) and `dropping_the_monitor_kills_and_reaps_the_ip_process`. No complete
  per-module mutation report was produced; mutation coverage is not claimed.
