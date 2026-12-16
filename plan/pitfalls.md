# Pitfalls and the checks that lock them

| Pitfall | Check |
|---|---|
| Building a shell string and passing it to a runner | `Runner` accepts only `Vec<String>`; guard rejects `Command::new("sh")`, `bash -c`, and template concatenation in product code; test a target containing `; rm -rf` |
| Using the internal interface without the Shared adapter opt-in and probe | Tests reject internal injection unless shared mode is enabled; capability matrix hides unproven actions; restore test verifies the primary link |
| A shared-adapter action appears without a proven capability | Matrix test covers managed/monitor/injection/AP and asserts unproven actions are hidden |
| Shared adapter leaves the primary link down or monitor on | Kill/probe cleanup test restores type, NM, rfkill and removes the transient monitor interface |
| Moving a WiFi netdev with `ip link set ... netns` | Unit test asserts the helper uses `iw phy ... set netns name`; the netdev move is rejected for cfg80211 interfaces |
| Changing global rfkill or regulatory domain for the whole machine | Helper test asserts rfkill is targeted to the attack wiphy and the previous regulatory domain is restored; watchdog test |
| `airmon-ng check kill` or a global `pkill` | Guard rejects both; WPS engine test asserts only the isolated interface is touched |
| Killing host `wpa_supplicant`/`NetworkManager` | Guard rejects `airmon-ng check kill`, `pkill wpa_supplicant`, `killall wpa_supplicant`; WPS engine test asserts no global kill |
| Leaving monitor mode or a stale namespace after a crash | Kill -9 recovery test restores the phy, sets managed mode, and verifies the internal default route |
| Root-owned capture files | Helper integration test asserts output files are owned by `PKEXEC_UID` |
| Ambient capabilities wider than needed | Helper test asserts only `NET_RAW`/`NET_ADMIN`/`NET_BIND_SERVICE`; unknown capability rejected |
| A destructive variant that runs while Safety Mode is below destructive | Runtime and UI tests assert the variant is filtered out; content guard requires `mode: destructive` and a warning |
| A destructive-only CVE shown in Safe mode | UI test asserts the entry is absent, not disabled; list filter is a pure function tested across all three modes |
| Safety Mode copy implies it gates the lab, Metasploit or user modules | Copy tests `MetasploitPage.test`, `LabPage.test` check “not gated by Safety Mode”/“separate surfaces”; `check_msf_wiring` forbids `SettingsStore`/`safety_mode` in `msf.rs` |
| Lowering Safety Mode stops or hides a lab | Lab lifecycle test asserts labs continue until Stop/Reset on the Lab page |
| A destructive variant with no warning | Content guard rejects it; the UI shows a persistent Safety Mode badge |
| A CVE check that flags a patched service | Every entry has a vulnerable and a patched fixture; false-positive evidence is mandatory |
| A check says Safe from a timeout, WAF or version-only evidence | Result test requires confirmed negative evidence for `safe`; otherwise `unknown`/`likely` |
| BLE lab features running without Safety Mode | State-machine test blocks account-key/HFP paths when the global mode is off; default scan is passive |
| Account keys persisted without explicit level B/C | Test asserts A writes nothing; B/C encrypt locally, never log/upload, and offer delete |
| HFP upload happens silently | Test asserts A/B never upload; C requires explicit per-run action, TLS and a user-provided endpoint |
| Terms acceptance missing or stale | First-run test blocks the app until `terms_accepted_version` matches `TERMS.md`; a new version re-prompts once |
| Secrets in logs or reports | Redaction test injects a password/PSK/API key and asserts it is absent from JSONL and export |
| Safety Mode audit leaks targets or command output | Audit test checks only timestamp, modes, user, job IDs and tool names are present |
| Evidence level silently changes or stores too much | Evidence test covers minimal/standard/full/custom, global and per-run override, 0600 for full, warning, no upload |
| Full audit silently stores command output or targets | Audit test covers default metadata and explicit full level, 0600, warning, no upload |
| Search leaks redacted evidence or full text | Search test indexes only the selected evidence level; redacted fields never appear in results or snippets |
| `useEffect` in React product code | ESLint `no-restricted-syntax` for `useEffect`; only `src/platform/effects.ts` and `src/platform/terminal-effects.ts` are exempt |
| Fixed waits (`sleep`, `setTimeout`, `thread::sleep`) | Guard rejects them in product code; tests wait on events with one shared patience helper |
| Unbounded process output or log growth | Ring-buffer test caps lines; JSONL rotates at a configured size |
| Rust panic on bad tool output (`unwrap`) | `clippy::unwrap_used` and `expect_used` denied in product code; parsers return `Result` |
| Cross-imports from frontend to backend | Boundary guard fails `src/` importing `src-tauri/`; Rust module graph check |
| Missing licence/attribution after copying content | Guard checks `LICENSE`, `THIRD-PARTY-NOTICES.md`, and every `content/` entry has a source/reference |
| Downloaded static tool with no checksum | Installer test rejects a wrong SHA-256 and a non-HTTPS URL |
| Interface renamed between boots | Adapter identity stores MAC and phy path; test renames the netdev and still selects the adapter |
| Wordlist or capture path with spaces/quotes | Runner and storage tests use paths with spaces, quotes, and Unicode |
| VNC creeping back into scope | `plan/features.md` has VNC dropped; guard rejects a `vnc` feature flag |
| Live scanning in CI | CI uses fake binaries and local fixtures; guard checks no test starts `nmap`/`nuclei`/`msf` against a non-loopback address |
| Missing proof for a feature | `scripts/guards.py` checks every feature row names a test; a feature without a test fails |
| A Lean model drifts from the implementation | Differential test feeds the same random inputs to the compiled model and the real function; mismatch fails |
| Mutation survivors are ignored | Sprint gate reports survivors per changed module; each is killed or accepted with a reason |
| `cargo-mutants` cannot build the Tauri crate in its scratch directory | Mutation script uses `--in-place`; unviable mutants are recorded as a tooling blocker, never as a pass |
| A lab target outside the lab network | Lab runner test rejects public IPs, host interfaces and the default route; exploit target guard test |
| A lab container reaching the host or LAN | Integration test asserts the `--internal` network has no route; no published port except loopback |
| A lab container with a host mount, Docker socket, host network or privileged flag | Lab runner test rejects each flag; `lab.yaml` schema denies them |
| A persistence demo surviving reset on the host or target | Test writes a marker inside the target, resets, asserts it is gone; host paths deny writes |
| A DoS lab exhausting the host | cgroup test asserts CPU/memory/PID limits and host responsiveness |
| A proprietary image redistributed with the app | License guard checks `sources.lock`; proprietary images are user-supplied |
| A lab that the host cannot run appears and fails at start | Catalog filter test hides wrong-arch/insufficient-RAM entries; installable runtime shows a requirement and install link |
| A `.crucible` package escapes or executes on the host | Import test rejects zip traversal, zip bombs, host mounts, Docker socket, privileged, host network, external target, unpinned image, bad checksum and invalid signature; exploit runs in the attacker container |
| An advanced lab silently escapes the isolated profile | Default test rejects every advanced flag; advanced test requires global opt-in, `requires_advanced`, explicit package trust and shows the host-integrated badge |
| A package starts automatically after import | Import test asserts install only; Start is an explicit action |
| A downloaded Nuclei template bypasses review | User-template test checks digest, source, banned strings, methods, confirmation and uncurated badge |
| A CVE pack update is unsigned or silently applied | Update test rejects bad signature, digest mismatch, old app and silent background install |
| A lab shell or container surviving reset | `fake_podman_lifecycle_start_exploit_isolation_stop_restart_reset_replay`, live pilot reset checks containers/network/volumes/ports closed, `live_podman_orphan_cleanup_removes_leftover_resources_and_marks_sessions` |
| A low-port target fails under `--cap-drop ALL` | Runner sets `--sysctl net.ipv4.ip_unprivileged_port_start=0` inside the disposable container netns; `check_lab_wiring` requires `--sysctl` and the exact netns-only sysctl; live PHP2Shell start proof |
| A patched build image reuses the vulnerable cached env layer | `build` passes `--no-cache`; `check_lab_wiring` requires `--no-cache`; live patched pilot tests assert marker absent |
| A lab start silently pulls an unpinned or unreviewed image | `--pull=never` on every run/build, digest pinning in `lab_content`, explicit `confirmed` digest match in `pull_image`, `settled digest tests`; `check_lab_wiring` requires `--pull=never` |
| A lab container reaches the host gateway, link-local metadata or public IP | `--internal --disable-dns` creates no default route; nft drops link-local/gateway; live probe asserts gateway/public/metadata/DNS blocked and CapEff zero; `live_podman_pilot...`, `inspect_fields_guard` |
| A lab container mounts the host, adds caps, runs privileged or uses host network | Runner constructs fixed argv with `--cap-drop ALL`, `no-new-privileges`, no mounts/devices, loopback-only publish; `inspect_fields_guard` verifies Podman inspect; live probe checks no mounts/socket |
| A lab target outside the current lab network or a host interface is accepted | `validate_lab_target` rejects public/private-outside-subnet/host IP/interface/gateway/loopback; `target_guard_rejects_public_host_and_gateway_targets`; exploit scripts repeat the guard; `check_lab_wiring` requires `validate_lab_target`/`LAB_GUARD_MESSAGE` |
| Hardware-incompatible lab shown and fails at start | `entry_from_manifest` hides wrong arch or insufficient CPU/memory; `catalog_hides_incompatible_labs_and_marks_runtime_missing_with_a_requirement`; runtime-missing labs stay visible with requirement |
| Lab session or transcript lost on reset/replay | `fake_podman_lifecycle...` asserts reset keeps transcript, replay marks previous replayed, links `replayed_from`, keeps old transcript and fresh run id; storage schema v8 migration test |
| Orphan lab container/network survives a crash | `cleanup_orphans` labels scan removes containers/networks/volumes, deletes nft tables, marks stale sessions reset; startup best-effort; `live_podman_orphan_cleanup_removes_leftover_resources_and_marks_sessions` |
| Lab build context contains traversal or symlink names | Embedded target file names validated flat; scratch build dir private 0600, removed after build; content guard requires `target/Containerfile` |
| QEMU used as the tool execution engine | Boundary test rejects QEMU outside the optional lab backend |
| A lab MSF session escaping the lab target guard | `lab_target_guard_refuses_public_ip_and_host_interfaces`, `lab_session_start_refuses_public_targets_before_storing_anything`, `MetasploitPage.test` refuse public IPs/host interfaces before storing a session; normal MSF has no such guard by design |
| A user MSF module installed or executed without an explicit action | `module_install_requires_explicit_path_copies_privately_and_never_runs` requires a chosen folder/`.rb`/zip, shows the module path and no-filter/never-run warning, copies privately 0600 and creates no job; `MetasploitPage.test` requires an explicit source; after install the app does not claim to filter it |
| A lab session lost after reset | `lab_reset_keeps_transcript_and_code_and_replay_gets_new_run_id` keeps transcript and code; reset deletes target state only, replay gets a new run id and marks the old session replayed |
| `LC_ALL=C` makes `airodump-ng` sleep for one second | `capture_uses_a_deterministic_scrubbed_environment` asserts `LC_ALL=C.UTF-8`; `scripts/bench.sh` records the per-tool floor |
| ANSI escape sequences parsed as a version (`"0m"`) | `version_extraction_ignores_ansi_escape_sequences` |
| A root helper accepts a generic `run` verb for allowlisted tools | `check_helper_no_generic_run` guard; `helper_rejects_generic_execution_verbs` and the helper CLI test |
| Boot repeats tool probes and adapter scans through `doctor` | `check_single_doctor_source` guard; boot invokes `doctor` once |
| A single output line grows without bound | `long_output_lines_are_capped_and_marked` caps at 64 KiB and marks truncation |
| Settings are world-readable or live in a shared directory | `settings_write_uses_private_permissions` and `settings_reject_group_or_world_writable_directories` |
| The Tauri CSP is disabled or the unused opener plugin returns | `check_csp` guard |
| A background shell job makes tests ignore SIGINT and wait for SIGKILL | `check_test_signal` guard requires `env --default-signal=INT` in both test scripts |
| Tauri `freezePrototype` breaks xterm 6 key enumeration | `check_csp` rejects `freezePrototype`; CSP and no-remote-content remain the boundary |
| Cancelling a job after the sink records `failed` leaves the wrong status | `cancel_job` marks `cancelled` before signalling; `cancellation_marks_the_persisted_job_cancelled` |
| Exporting an XML path outside the reports directory | `export_job` canonicalises and requires the reports prefix; `xml_export_copies_only_from_the_reports_directory` |
| Screenshots with a personal home path | proof scripts use `XDG_DATA_HOME`/`XDG_STATE_HOME` under `/tmp`; inspect OCR for the username before committing |
| A job or terminal writes unbounded output | `MAX_LOG_BYTES` quota + truncation test; terminal sessions are capped; text export is capped |
| Closing a terminal leaves background descendants | `closing_a_terminal_kills_background_children`; `kill_tree` scans `/proc` descendants |
| Clipboard paste executes extra lines or control bytes | `sanitizePaste` tests; bracketed xterm paste; multi-line confirmation |
| A pre-created symlink or shared directory redirects logs/exports | `private_directories_reject_symlinks_and_shared_write`; `create_new` logs; 0600 atomic exports |
| Nmap policy is only in the frontend | `validate_job_args` in `run_job`; tests reject `--`, resume, target lists, scripts, root/output flags |
| Search indexes passwords or tokens | `search_does_not_index_secret_arguments`; `--password`, tokens and hydra `-p` are redacted |
| A UTF-8 boundary breaks job log tail | `tail_handles_a_multibyte_window_boundary` |
| A fast job exits before `activeJobId` is set | App reloads job output/status after `run_job` returns; log sink is persisted before the UI event |
| Nuclei findings are parsed from the job event log, not raw stdout | `nuclei_findings_survive_a_long_stdout_line`; raw `<job>.stdout` is 0600 and separate from JSONL |
| Nuclei target carries URL userinfo or hand-built flags | `plan_rejects_userinfo_and_enforces_job_argv`; `run_job` calls `validate_job_args` |
| LAN XML expands internal entities or accepts off-subnet hosts | `xml_entities_and_out_of_scope_hosts_are_rejected`; DTD entities rejected and `filter_hosts` applied |
| Arsenal timestamp overflows the UI date formatter | `store_rejects_out_of_range_imported_at`; frontend invalid-date guard and page ErrorBoundary |
| A CVE variant runs above the current Safety Mode | `the_mode_gate_refuses_before_opening_a_socket`; `filtered` hides the variant and `cve_run` re-reads the mode |
| A destructive CVE variant ships without a warning | `destructive_without_a_warning_is_rejected`; `scripts/build_cve_pack.py --check` and the Rust loader both reject it |
| A timeout, WAF, malformed response or catch-all page is reported as safe | `a_timeout_is_unknown_never_safe`, `a_malformed_http_response_is_unknown`, `every_curated_entry_classifies_vulnerable_patched_and_ambiguous_fixtures` |
| A baseline that already exposes the vulnerable content is credited to the bypass | `a_baseline_that_already_matches_the_vulnerable_probe_is_unknown` |
| A CVE check follows a redirect off the target | `redirects_are_not_followed`; the engine sends at most two requests and never follows `Location` |
| A CVE response body is stored or leaks into evidence | `every_curated_entry_classifies_vulnerable_patched_and_ambiguous_fixtures` serialises evidence and asserts no body marker |
| A content path or header injects CRLF, a shell endpoint or an engine-owned header | `request_methods_paths_and_headers_are_restricted`; loader rejects `%0d`, `%0a`, `Host`, state-changing endpoints |
| An oversized CVE response grows memory | `an_oversized_response_is_unknown`; response capped at 256 KiB |
| The CVE pack index is stale after editing an entry | `guards.py --self-test` copies the real pack, edits one entry and requires a stale-index error |
| CVE history grows without bound | `cve_runs_are_retained_to_five_hundred_rows`; insert transaction prunes to 500 |
| A CVE run stores a malformed body hash or unknown project | `cve_runs_reject_invalid_fields_and_unknown_projects`; storage validates before insert |
| A truncated or incomplete HTTP body is matched as if complete | `a_truncated_content_length_response_is_unknown`, `a_truncated_chunked_response_is_unknown`; complete chunked bodies are decoded by `a_complete_chunked_baseline_is_decoded` |
| A content path hides a banned endpoint behind percent encoding | `request_methods_paths_and_headers_are_restricted`; loader and guard decode before checking |
| Baseline metadata is shown as probe evidence after a probe failure | `record_response` writes body metadata only for the probe; timeout tests assert baseline-only evidence |
| Lowering Safety Mode between baseline and probe still sends the probe | `lowering_the_mode_between_baseline_and_probe_stops_the_probe`; result is `skipped/mode_changed` after one request |
| A stale mode refresh shows above-mode variants | `refreshCve` sequence guard and `setCvePack(null)` before reload; `cve_run` still rejects |
| A selected device is persisted with the stale `included` value after a scan | `selected_device_clones_are_marked_included`; the scan marks every selected clone included before persisting |
| An audit target is outside the resolved RFC1918 subnet | `contains_excludes_network_and_broadcast_for_normal_prefixes`, `audits_only_accept_private_narrow_scopes_and_contained_gateways`, and the per-device scope check in `scan_device_with_result` |
| A public, CGNAT, link-local, loopback or VPN interface is audited | `only_private_narrow_non_loopback_interfaces_are_valid`; `scope::probe` rejects virtual/tunnel names, non-RFC1918, `/23`+ and loopback |
| A gateway outside the subnet or not a usable host is accepted | `a_gateway_outside_the_subnet_invalidates_the_candidate`, `audits_only_accept_private_narrow_scopes_and_contained_gateways` |
| A randomized MAC is used as a stable identity | `randomized_macs_are_not_identity`; dedupe falls back to IP for locally administered MACs |
| A device outside the audit or a non-member id is checked | `audit_rows_require_known_devices_and_valid_ids`; `audit_scan` rejects unknown/out-of-scope ids before a task starts |
| The audit level exceeds the global Safety Mode | `auditLevelAllowed` frontend tests; `audit_start` and `audit_scan` compare ranks in Rust and refuse before a socket |
| An intrusive home-audit variant runs without level, global mode and per-device opt-in | `intrusive_variants_require_an_intrusive_audit_and_per_device_opt_in`; `policy::variant_permitted`; `safe_audits_never_select_intrusive_or_destructive_variants`; `check_audit_wiring` guard; Lean `variantAllowed` theorems + differential |
| Destructive home-audit content runs before reviewed spare-device content exists | `audit_start`/`audit_scan`/`audit_retest` refuse `destructive`; `check_audit_wiring` guard; UI marks Destructive Not shipped; Lean `destructive_needs_spare_and_destructive_mode` |
| A UPnP description uses an external entity or an off-link LOCATION | `parses_upnp_description_and_detects_wan_mapping`, `parses_ssdp_and_rejects_off_link_locations`; no redirects, same-source host and in-scope IPv4 only |
| A share report leaks MAC, OUI, hostname, friendly name, ONVIF serial, TLS subject/issuer, ONVIF scope or SMB computer/workgroup | `share_markdown_redacts_identifiers_and_local_keeps_them`, `json_report_carries_findings_and_redacts_identifiers`; `is_identifying_field` list |
| A report file is group/world-readable or overwritten | `report_files_are_written_private`; `write_report_file` uses `create_new` and `0600` under the private reports directory |
| A vulnerable/patched/ambiguous fixture changes result with a new home entry | `every_curated_entry_classifies_vulnerable_patched_and_ambiguous_fixtures` runs all twelve entries and all thirteen variants through all three fixtures |
| Link loss leaves the audit running or resumes automatically | `link_aborted`, `a_raised_cancellation_flag_aborts_the_scan_loop`, `LinkMonitor`, `cve::run_variant_guarded_cancel`; real root-netns route removal in `plan/sprint-06.md` produces `aborted-link-lost`, a cancelled scan job, kept earlier-batch evidence and no resume |
| Removing the default route is masked by a fallback to the old gateway | `scope::read_link_state` uses the old gateway only when `/proc/net/route` cannot be read; link-loss proof observed the route-removal event |
| Two interfaces on the same subnet produce duplicate scope choices | `duplicate_subnet_candidates_prefer_valid_and_default_interfaces`; `merge_candidate` keeps one valid/default candidate per subnet |
| A retest resolves findings when its scan was aborted or never selected the device | `reconcile_retest` runs only after `Completed`; `retest_reconciliation_resolves_missing_and_keeps_reproduced_findings`; aborted/failed scans keep the earlier audit untouched |
| A retest is created without its own attestation or across projects/scopes | `audit_retest` requires attestation, refuses a changed interface/gateway and keeps `project_id`; `retests_link_to_the_source_audit_and_keep_finding_history` rejects a cross-project retest |
| Search indexes MAC, OUI or serial or keeps audit documents after delete | `audit_search_indexes_audit_device_and_finding_without_identifiers` asserts hits omit MAC and deleting an audit removes audit/device/finding documents |
| Audit stages are not traceable in jobs | `audit_stage_jobs_keep_private_output_and_link_to_the_audit`, `job_records_carry_audit_id_and_stage`; discovery and scan jobs carry `audit_id`/`audit_stage`, 0600 output and valid JSONL |
| mDNS compression pointers loop, truncate or map off-scope addresses | `rejects_truncated_packets_and_pointer_loops`, `ignores_out_of_scope_a_records`, `parses_ptr_srv_a_with_compression_and_merges` |
| ONVIF `XAddrs` points off-link or to another host, or XML expands entities | `parse_xaddr_accepts_in_scope_http_and_rejects_unsafe_targets`, `ws_discovery_parses_namespaced_xaddrs_and_filters_off_link`, `probe_reports_auth_required_and_rejects_out_of_scope`, `ws_discovery_rejects_malformed_oversized_and_xxe` |
| SMB negotiation or `smb-os-discovery` XML trusts malformed input or XXE | `parses_smb2_negotiate_responses_with_and_without_netbios_header`, `parses_smb1_negotiate_responses_with_and_without_netbios_header`, `rejects_truncated_and_malformed_negotiate_responses`, `parses_nmap_smb_os_discovery_xml_elements`, `rejects_xxe_doctype_subsets_and_oversized_xml` |
| TLS output parsing mistakes any subject/issuer as self-signed or leaks the CN in a finding | `parses_self_signed_and_ca_signed_tls_output`; self-signed finding evidence says subject equals issuer without embedding the CN; share report redacts TLS subject/issuer observations |
| Retest creates new findings without linking to earlier ones or leaves earlier open findings unresolved | `retest_reconciliation_resolves_missing_and_keeps_reproduced_findings`; `attach_retest_references` and `reconcile_retest`; both audits receive `retest_completed` |
| A scope/state model drifts from Rust | `the_lean_audit_model_agrees_with_the_rust_policy` runs 780 Lean truth-table lines against `scope_policy_allows`, `usable_host`, `advance_status` and `variant_permitted` |
| A pending audit is started twice | `the_audit_gate_is_single_flight` |
| Using `airmon-ng check kill`, `pkill`/`killall`, or a global WiFi kill leaves host connectivity down | `check_wifi_isolation` guard self-test; `helper_ops_reject_bad_caps_and_targets_before_commands`; WPS engine fake-radio test asserts no global process kill |
| Moving a WiFi netdev with `ip link ... netns` instead of the whole wiphy | Guard rejects netdev-netns moves; `isolated_start_moves_whole_wiphy_with_iw_and_never_netdev_netns` asserts `iw phy <phy> set netns name crucible-attack` |
| Changing global rfkill or regulatory domain for the whole machine | Target-only `rfkill unblock <index>`; `regulatory_change_is_watched_and_restored_before_operations` asserts previous `iw reg set PT`; guard rejects `rfkill unblock all` and `iw reg set` outside helper ops |
| Root-owned capture files or world-readable handshakes/wordlists | Helper tools run via `setpriv --reuid` as invoking UID; app sets capture files 0600; `handshake_import_export_rename_delete_are_private_and_non_overwriting`, `wordlist_import_generate_preview_and_delete_caps_and_normalizes`, real capture files 600 owned by user in `plan/sprint-07.md` |
| Ambient capabilities wider than needed | `cap_flag_list`/`helper_ops_reject_bad_caps_and_targets_before_commands`; helper builds `-all,+net_raw,+net_admin` bounding set; guard requires explicit `--ambient-caps`/`--bounding-set` |
| Shared adapter shows unproven actions or leaves primary link down/monitor on | `shared_mode_uses_transient_monitor_and_restores_primary_link`, `shared_adapter_mac_change_needs_proven_capabilities`, `WifiPage.test`, capability matrix model tests; guard rejects unapproved capability lists |
| Shared mode is mislabeled as isolated | `WifiPage.test` asserts the shared warning and absence of capture before monitor proof; helper state reports `shared: true`; UI badge “Shared adapter · not isolated” |
| An active session namespace is misreported as stale and offers recovery | `inventory_does_not_mark_an_active_session_namespace_as_stale`; inventory asks helper `netns.state` instead of only checking `/run/netns` |
| A kill -9, helper crash or stale namespace leaves monitor mode or host failure | `recovery_restores_journal_or_stale_namespace_and_refuses_protected_phy`; real app kill -9 recovery in `plan/sprint-07.md` returns wiphy, managed type, clears journal and keeps `wlo1` route/gateway |
| NetworkManager loses the adapter after wiphy return | Stop brings the interface down, sets managed type inside the namespace and only unmanages an adapter that was connected/connecting; handback restores managed mode/reconnect; `stop_kills_namespace_tools_returns_wiphy_restores_type_mac_nm_rfkill_and_reg`, real NM/routes proof in `plan/sprint-07.md` |
| Deauth or WPS runs outside Destructive mode or with broadcast by default | `deauth_refuses_in_safe_mode_before_any_helper_call`, `wps_engine_emits_crucible_events_against_a_fake_radio_and_needs_destructive_mode`, `deauth_requires_explicit_target_and_bounded_count`, `WifiPage.test` asserts no form in Safe mode and broadcast unchecked/client required |
| A capture is unbounded or a timeout kills host tools | `validate_duration`, `helper` graceful timeout bounded 1–120 s, real 10 s capture in `plan/sprint-07.md`; `LC_ALL=C.UTF-8` scrub test |
| Handshake verification reports a verified handshake when none exists or misses a real one | Verification converts with `aircrack-ng -j` and requires written HCCAPX plus cleaned temp files; `lab_capture_verifies_and_cracks_with_a_known_wordlist`, real import `verified/1 handshake` in `plan/sprint-07.md` |
| A captured handshake or wordlist overwrites an existing export or leaks permissions | `handshake_import_export_rename_delete_are_private_and_non_overwriting` rejects overwrite and checks 0600; `create_new` + 0600 files; `wordlist_import_generate_preview_and_delete_caps_and_normalizes` |
| WPS events leak recovered PIN/PSK material | `wps_events_redact_secrets_and_report_outcome`, `wps_engine_emits_crucible_events_against_a_fake_radio_and_needs_destructive_mode`; events redact secret-bearing lines and include no PIN |
| A WiFi model drifts from Rust | `the_lean_wifi_model_agrees_with_the_rust_policy` runs 336 Lean truth-table lines against `advance_phase`, `capability_matrix`, `action_allowed` and `shared_mac_change_allowed` |
| A v4 database or older v3 database fails on the WiFi schema upgrade | `schema_v4_database_migrates_to_v5_and_adds_wifi_tables`, `schema_v3_database_migrates_to_current_without_losing_rows`; schema v5 creates WiFi tables before setting user_version |
| UI screenshots leak the host adapter MAC or home SSIDs | Adapter MACs displayed masked (`maskMac`); proof screenshots use synthetic lab capture/wordlist and inspect OCR before commit |
| Arsenal template value changes argv or shells out | Values are validated by type and substituted into one argv element; `variable_values_are_validated_and_never_split_arguments`; no shell guard |
| An Arsenal template runs without review or above the current Safety Mode | `prepare_run_requires_confirmation_and_the_matching_safety_mode`; `arsenal_run` requires `confirmed: true` and re-reads `settings.get()` before spawning; `ArsenalPage.test` disables run until the review checkbox |
| Malformed Arsenal content ships or drifts from the embedded copy | `malformed_templates_are_rejected`; `check_arsenal` guard validates schema, variables, mode/warning, references and every `include_str!` embedding, with self-test mutation |
| Arbitrary Hydra flags bypass the Crucible dialog | `validate_job_args_rejects_arbitrary_hydra_flags`; `run_job` runs `hydra::validate_job_args`; `plan_validates_single_credentials_and_service_url` |
| Hydra single password leaks into preview/logs/reports | Preview uses `redactHydraArgs`; search redacts `-p`; project reports collect `secret_arg_values` and scrub them when redacted; `redacts_a_single_password_in_displayed_args`, `redacted_markdown_and_json_contain_evidence_without_secrets` |
| Cameradar RTSP userinfo or crafted output leaks secrets | `sanitize_rtsp` strips userinfo before storage; `parser_extracts_cameras_and_credentials_without_rtsp_userinfo`; `export_writes_private_redacted_and_local_files_without_overwrite` |
| Project report leaks handshake secrets or overwrites reports | `redacted_markdown_and_json_contain_evidence_without_secrets`; `local_report_keeps_local_evidence_and_validates_requests`; `write_private_file` uses `create_new` 0600 and tested exclusive; `saved_reports_are_private_exclusive_and_distinct` |
| Schema v6 migration drops WiFi rows | `schema_v5_database_migrates_to_v6_without_losing_wifi_rows` seeds v5 handshake/wordlist rows, migrates and inserts an Arsenal run |
| Schema v7 migration drops existing rows | `schema_v6_database_migrates_to_v7_without_losing_rows` seeds v6 Arsenal/WiFi rows, migrates and round-trips module, payload and lab session rows |
| Arbitrary msfvenom flags or output paths bypass the private payloads directory | `msfvenom_plan_builds_exact_args_and_rejects_bad_requests`; `run_job` calls `validate_msfvenom_job_args`; `msfvenom_verify_hashes_and_locks_the_generated_payload` |
| A fast msfvenom job exits before the active payload ref is set | `runPayload` rechecks `listJobs` after setting the ref (same pattern as the existing fast-job guard); real-app proof with an instant fake msfvenom reached `verified` |
| Metasploit or lab content drifts from the embedded copy or ships malformed | `check_msf_content` guard validates schemas, fields, references and `include_str!` embedding with self-test; `embedded_presets_and_exercises_are_valid` |
| Terminal output emitted before the xterm view mounts is lost | `terminal-buffer.test.ts` proves replay-once buffering; real-app raw console proof shows the instant prompt |
| A user module zip escapes the module directory or installs silently | `module_install_requires_explicit_path_copies_privately_and_never_runs` rejects zip traversal, symlinks, duplicates and non-`.rb` files; files are private 0600 and no job is created |
| A GATT write ACK is treated as a WhisperPair vulnerability | `write_ack_only` simulator mode returns `inconclusive`, not `vulnerable`; engine decrypts and validates a KBP response type/address before Vulnerable; `probe_verdicts_match_simulator_modes_and_never_store_key_material`, real app Safe/Intrusive proof |
| A valid KBP response in pairing mode is reported as the state-predicate defect | `pairing_mode_advertisement_blocks_vulnerable_verdict` returns `inconclusive` with `pairingModeWarning`; UI shows the warning and `BlePage.test` covers evidence text |
| Verification-only path writes passkey/account key or pairs | `guarded_write` with `LabScope` is the single write gateway; `probe_scope_writes_only_kbp_and_never_pairs_or_writes_account_key` records only one KBP write and asserts zero Pair calls; `scope_guard_is_the_single_write_gateway` |
| Missing model public key falls back to a fake key or sends a write | `resolve_model_material` errors before connect; `missing_model_key_fails_closed_before_connect` asserts no connect stage; `BlePage.test` disables the probe when `0xF00000` has no key; real app lookup shows “Model public key unavailable; active probe fails closed” |
| Account keys are persisted, logged, exported or flooded, or lab chain runs without Destructive/lab focus | `AccountKey`/`SessionKey` zeroize on drop; evidence asserts `accountKeyPersisted: false`/`noKeyMaterialRecorded: true`; `lab_chain_completes_bond_passkey_and_single_account_key_write`, `lab_chain_scope_writes_kbp_passkey_and_one_account_key_block`; `safety_levels_gate_passive_probe_and_lab_chain`, `lab_focus_is_single_target_and_expires`, `safety_drop_cancels_operations_and_clears_lab_focus`; `check_ble_wiring` forbids flooding and requires one account-key write |
| Fast Pair parser rejects high-bit Model IDs or panics on malformed TLV | `ad_parser_decodes_fast_pair_model_id_with_high_bit_and_truncated_is_error`, `fast_pair_account_data_parses_filter_salt_battery_and_unknown_fields`, `fast_pair_le_audio_sharing_payload_parses_model_id_and_capability_map`; malformed/truncated inputs return data and never panic |
| BLE or GeoMac addresses leak in the UI or KML/CSV export | UI masks BLE/GeoMac BSSIDs; export defaults `include_addresses.unwrap_or(false)`; `kml_and_csv_exports_escape_and_redact_by_default`, `wloc_lookup_creates_local_pin_with_masked_address_and_no_persistence_on_miss`, `check_geomac_wiring`; real app KML contains `AA:BB:CC:**:**:**` only |
| GeoMac WLoc lookup runs automatically or over plaintext | Lookup only on explicit single-BSSID UI action; `curl_args` fixes `--proto =https`/URL, request in private 0600 file; `wloc_request_has_apple_header_and_normalized_mac`, `check_geomac_wiring`; real app synthetic miss created no pin |
| GeoMac export overwrites a file, lands world-readable, or CSV/XML is injectable | `write_export_file` uses `create_new(true)` + `0600`; `export_files_are_private_and_never_overwritten`; `kml_and_csv_exports_escape_and_redact_by_default` checks XML escape, CSV quoting and formula prefix; `validatePinForm` and Rust validation reject bad coordinates/BSSIDs |
| GeoMac import partially inserts before rejecting a malformed pin | `geomac_import_json_inner` validates every entry and dedupes before insert; `import_validates_atomically_dedupes_and_accepts_alt_field_names`; checks duplicate skip and atomic failure |
| New lazy pages push the main bundle over the 500 kB warning | App lazy-loads BlePage, GeomacPage, ToolboxPage, SettingsPage, CvePage and HomeAuditPage; `npm run build` reports main 469.95 kB with zero warnings in the gate/proof |
