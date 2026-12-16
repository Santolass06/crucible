# Features

Every feature names how a user reaches it and the test that proves it. A feature
with no proof is not done. Status values: `planned`, `building`, `done`,
`dropped`.

## Core

| Feature | User path | Proof | Status |
|---|---|---|---|
| First-run setup | Launch → Setup | Terms gate, first run, doctor output | done |
| Toolchain manager | Toolchain | Read-only detection and versions; install is M2 | building |
| Doctor | Toolchain → Doctor | Tools, adapters, helper, disk, stale namespace, notes | done |
| App update | Settings → About | Signed release check, changelog, checksum; user confirms; no silent install | planned |
| Uninstall / cleanup | Settings → Data | Default keeps user data; explicit “delete everything” removes projects/evidence/labs/cache/config; system tools only if marked | planned |
| Doctor | Toolchain → Doctor | Adapter, caps, polkit, OpenCL, BLE, disk checks with fixture results | planned |
| Dashboard | Home | Scratch, Safety badge, tools/adapters/helper/disk, Doctor, recent jobs, quick actions | done |
| Projects | Projects | Scratch + create/list/select; targets/evidence M2 | building |
| Quick run / Scratch | Any tool, no setup | Scratch job history and search; promote items to a project later | building |
| Global search | Ctrl+Shift+P | FTS5 over projects/tools/jobs/audit/device/finding; palette opens the selected audit; `audit_search_indexes_audit_device_and_finding_without_identifiers`; no MAC/OUI/serial indexed | done |
| Teaching review bundle | Project → Export → Review | Read-only HTML + JSON, no executable lab content, redaction by default, teacher/mentor view | planned |
| Command palette | Ctrl+Shift+P | Navigation, Scratch, Safety Mode, Terminal/Nmap, FTS search results | done |
| Terminal | Toolbox → Terminal | 10 PTY tests incl. background tree kill; real screenshot; safe paste | done |
| Logs | Drawer → Logs | Default metadata audit; configurable full audit (command/output), local 0600, warning; filters/export redact secrets | planned |
| Settings | Settings | Theme, Safety Mode, terms status, data paths; evidence/audit M2 | done |
| About/licenses | Drawer → About | Renders upstream commit, GPL-3.0, third-party notices | planned |
| Terms gate | First run | Blocks until `terms_accepted_version` matches `TERMS.md`; tested | done |
| Quality gate | `scripts/test.sh` | Guards, ESLint, Vitest, build, Rust fmt/clippy/test, Lean | done |
| Performance budgets | `scripts/bench.sh` | Doctor 11.5-13.4 ms cold / 1.3 ms warm, tool detection 10.8-11.9 ms cold / 0.07 ms warm, fast loop 1.3-1.8 s, gate 4.2 s, startup 347-629 ms; floor documented in `plan/limits.md` | done |
| Security invariants | Gate | No generic root runner, strict CSP, no opener, scrubbed env, bounded argv/output/jobs, private settings, no `unsafe` | done |
| Lean models | `scripts/models.sh` | Safety visibility model; `AuditModel.lean` 780-line Rust differential; `WifiModel.lean` isolation state/capability/action theorems + 336-line Rust differential `the_lean_wifi_model_agrees_with_the_rust_policy` | done |
| Mutation gate | Sprint gate | `scripts/mutation.sh` uses `--in-place`; partial run killed two link-monitor survivors with new tests; full diff (795 mutants, 39-176 s rebuild each) not yet completed | building |
| Safety Mode | Settings | Safe/Intrusive/Destructive; persistent badge; backend persistence; no per-action consent | done |

## Network

| Feature | User path | Proof | Status |
|---|---|---|---|
| Home Network Audit | Toolbox → Home audit | Scope guard, attestation, discovery/dedupe, HTTP/TLS/RTSP/UPnP/ONVIF/SMB fingerprints, Safe/Intrusive curated checks, findings and report; synthetic /24 real-app runs in `plan/sprint-05.md` and `plan/sprint-06.md` | done |
| Home audit inventory | Home audit → Review | Gateway/self/unknown flags; randomized MAC is not identity; unknown devices passive until selected; per-device Intrusive opt-in; `selected_device_clones_are_marked_included`, `intrusive_variants_require_an_intrusive_audit_and_per_device_opt_in` | done |
| Home audit report | Home audit → Report | Markdown/JSON; retest lineage, status, coverage and limits; share export redacts MAC/OUI/hostname/friendly name/serial/TLS subject/ONVIF scope/SMB computer; `report_files_are_written_private`, redaction tests | done |
| Home audit full matrix | Home audit | mDNS/TLS/ONVIF/RTSP/SMB fingerprint modules and tests; twelve-entry pack; Anpviz intrusive variant; retest reconciliation; search indexing; audit stage jobs; link-loss cancellation; Lean scope/state/variant model with differential; `plan/sprint-06.md` | done |
| Attack adapter selection | Toolbox → WiFi → Adapter inventory | Stable fingerprint (permanent MAC, phy, USB path) stored 0600 in `wifi.json`; internal `wlo1` and PCI adapters rejected for isolated mode; shared mode requires explicit acknowledgement; `internal_and_pci_adapters_cannot_be_isolated_and_shared_needs_ack`, `wifi_config_round_trips_privately_and_rejects_bad_identity`, `WifiPage.test`, real proof in `plan/sprint-07.md` | done |
| Isolated monitor mode | Toolbox → WiFi → Session → Enable monitor | Whole-wiphy `iw phy ... set netns name` move; target-only rfkill; regdomain watchdog and restore; verifies namespace contains only the attack interface; `isolated_start_moves_whole_wiphy_with_iw_and_never_netdev_netns`, `stop_kills_namespace_tools_returns_wiphy_restores_type_mac_nm_rfkill_and_reg`, `regulatory_change_is_watched_and_restored_before_operations`, `recovery_restores_journal_or_stale_namespace_and_refuses_protected_phy`, real MT7612U proof and kill -9 recovery in `plan/sprint-07.md` | done |
| Shared adapter mode | Toolbox → WiFi → Adapter inventory → Use shared | Explicit acknowledgement and warning label; transient `crucible-mon` monitor interface; injection probe; capability matrix; restore removes transient interface and restores primary link; `shared_mode_uses_transient_monitor_and_restores_primary_link`, `shared_adapter_mac_change_needs_proven_capabilities`, `WifiPage.test` (real shared hardware not exercised to keep `wlo1` online) | done |
| WiFi capability matrix | Toolbox → WiFi | managed → scan; monitor → capture; +injection → deauth/WPS only in Destructive Safety Mode; AP only if proven; unproven actions not rendered; `capability_matrix_hides_unproven_actions`, `the_lean_wifi_model_agrees_with_the_rust_policy`, `model.test.ts`, `WifiPage.test` | done |
| WiFi scan | Toolbox → WiFi → Scan access points | `iw dev <if> scan` inside the isolated namespace with scrubbed env; parser fixture test `parses_iw_scan_fixture_into_aps`; UI table shows BSSID/SSID/channel/signal/security/WPS/clients; scan stage job recorded | done |
| Handshake capture | Toolbox → WiFi → Capture handshake / packets | Bounded `airodump-ng` with `LC_ALL=C.UTF-8`, target BSSID optional, private 0600 PCAP/CSV; CSV parser `parses_airodump_csv_with_clients_and_quoted_ssid`; verification via aircrack-ng `-j` conversion `lab_capture_verifies_and_cracks_with_a_known_wordlist`; real 10 s capture and clean stop in `plan/sprint-07.md` | done |
| Deauth | Toolbox → WiFi → Targeted deauth | Explicit BSSID, client required unless broadcast checkbox is explicitly enabled, count 1–32, channel must match monitor; requires injection probe and Destructive Safety Mode in UI and backend; `deauth_requires_explicit_target_and_bounded_count`, `deauth_refuses_in_safe_mode_before_any_helper_call`, `monitor_capture_probe_deauth_and_wps_are_capability_and_channel_gated`, `WifiPage.test`; lab hwsim deauth capture in `plan/sprint-07.md` | done |
| WPS | Toolbox → WiFi → WPS engine | Bounded WPS exchange emits `CRUCIBLE:` JSON events, redacts PIN/PSK material, requires injection probe and Destructive Safety Mode, never kills host wpa_supplicant/NetworkManager; `wps_events_redact_secrets_and_report_outcome`, `wps_engine_emits_crucible_events_against_a_fake_radio_and_needs_destructive_mode`, `check_wifi_isolation` guard | done |
| MAC changer | Toolbox → WiFi → MAC changer | Changes MAC inside the namespace after monitor setup and restores the captured original on stop; shared mode only when monitor and injection probe passed; `stop_kills_namespace_tools_returns_wiphy_restores_type_mac_nm_rfkill_and_reg`, `shared_mode_uses_transient_monitor_and_restores_primary_link`, `shared_adapter_mac_change_needs_proven_capabilities`; real MAC change/restore in `plan/sprint-07.md` | done |
| Handshakes | Toolbox → WiFi → Handshakes | Private 0600 storage under the data directory; import, verify, rename, export without overwrite, delete; cracked state persists; `handshake_import_export_rename_delete_are_private_and_non_overwriting`, `lab_capture_verifies_and_cracks_with_a_known_wordlist`, `wordlists_and_handshakes_round_trip_with_validation`; real import/verify/crack in `plan/sprint-07.md` | done |
| Hashcrack | Toolbox → WiFi → Handshakes → Crack | Hash type detection; aircrack-ng and hashcat crack plans; hashcat output fixture; cancellation kills the process group; result stored in `wifi_handshakes` and `crack_runs`; `hash_type_detection_and_crack_plans_are_strict`, `crack_plan_and_run_cancel_are_bounded`, `lab_capture_verifies_and_cracks_with_a_known_wordlist`; hashcat binary not installed on reference host, fixture-level proof only | done |
| Local network | Toolbox → Local Network | Private subnet guard; Nmap XML + ARP fixtures; real loopback discovery | done |
| Nmap | Toolbox → Nmap | 13 plan/policy tests; real localhost job; XML parse; cancel path; screenshot | done |
| Nuclei | Toolbox → Nuclei | Severity/argv plan; raw stdout findings; backend plan validation | done |
| SearchSploit | Toolbox → Arsenal | JSON fixture; reviewed import to Arsenal | done |
| Arsenal templates | Toolbox → Arsenal → Curated templates | Embedded `content/arsenal/*.json` templates validated in Rust and guards; `{IP}`, `{PORT}`, `{MAC}`, `{GW}`, `{MASK}`, `{USER}` substitution as single argv elements; dry-run preview, explicit confirmation, live Safety Mode gate, `arsenal_runs` schema v6 and job log; local loopback fixture run with real Nmap; `embedded_templates_are_valid_and_cover_ip_and_port`, `malformed_templates_are_rejected`, `variable_values_are_validated_and_never_split_arguments`, `prepare_run_requires_confirmation_and_the_matching_safety_mode`, `template_with_ip_and_port_runs_against_a_local_fixture`, `ArsenalPage.test`, `guards.py --self-test` | done |
| Hydra | Toolbox → Hydra | Service allowlist with default ports; target and credential validation; private wordlist lookup by ID; exact argv validation in `run_job`; plain-output parser; fake-binary runner and cancel; `plan_validates_single_credentials_and_service_url`, `plan_rejects_bad_credentials_targets_services_and_tasks`, `validate_job_args_rejects_arbitrary_hydra_flags`, `fake_hydra_run_emits_parseable_findings`, `fake_hydra_cancel_stops_the_process`, `parser_reads_hydra_found_lines_and_ignores_noise`, `HydraPage.test`; binary absent on reference host/CI so live run not exercised | done |
| Cameradar | Toolbox → Cameradar | Static binary detection in the tool registry; one-host plan and argv validation; plain-output parser with RTSP userinfo stripped; private 0600 Markdown/JSON export with redaction on by default; `plan_validates_the_target_and_builds_exact_args`, `job_args_reject_arbitrary_cameradar_flags`, `parser_extracts_cameras_and_credentials_without_rtsp_userinfo`, `parser_ignores_malformed_credentials_and_hostile_input`, `export_writes_private_redacted_and_local_files_without_overwrite`, `CameradarPage.test`; binary absent on reference host/CI | done |
| Project reports | Toolbox → Reports | Markdown/JSON evidence bundle from stored jobs, CVE runs, audits/findings, handshakes and Arsenal runs with SHA-256 manifest; private exclusive 0600 files; redaction on by default removes passphrase/SSID/BSSID/secret argv and scrubs rendered text; `redacted_markdown_and_json_contain_evidence_without_secrets`, `local_report_keeps_local_evidence_and_validates_requests`, `saved_reports_are_private_exclusive_and_distinct`, `private_files_are_exclusive_and_private`, `ReportsPage.test` | done |
| Metasploit (normal) | Toolbox → Metasploit | Raw `msfconsole` PTY with transcript; embedded curated presets (inert snippets); live module browser via fixed `-q -x "show exploits/auxiliary; exit"`; explicit user module install from folder/`.rb`/`.zip` into private 0600 modules dir with filter/never-run warning; `msfvenom` allowlists, exact argv, private output, verified SHA-256 history; sessions via fixed `-q -x "sessions -l; exit"`; no app module filter; `embedded_presets_and_exercises_are_valid`, `msf_console_profile_validation_and_fake_binary_pty`, `module_table_parser_handles_numbered_and_unnumbered_rows`, `sessions_parser_reads_aligned_table`, `modules_and_sessions_run_fixed_argv_and_parse_output`, `module_install_requires_explicit_path_copies_privately_and_never_runs`, `msfvenom_plan_builds_exact_args_and_rejects_bad_requests`, `fake_msfvenom_process_generates_payload_and_verification_hashes_it`, `MetasploitPage.test`, `docs/proof/sprint-09-msf.md`; binaries absent on reference host/CI so live Framework not exercised | done |
| Metasploit (lab) | Lab → Open MSF lab profile / Toolbox → Metasploit → Lab profile | Guided exercises and walkthrough; disposable loopback HTTP target with private 0600 state; loopback-only target guard refusing public IPs and host interfaces; raw console with transcript save; reset clears target state only; session store keeps transcript and code snapshot; replay creates a new run id; `lab_target_guard_refuses_public_ip_and_host_interfaces`, `lab_session_start_refuses_public_targets_before_storing_anything`, `lab_target_serves_http_writes_state_and_reset_clears_state_only`, `lab_reset_keeps_transcript_and_code_and_replay_gets_new_run_id`, `lab_transcript_is_bounded_and_rejects_nul`, `MetasploitPage.test`, `LabPage.test`, `docs/proof/sprint-09-msf.md`; disposable target is app-owned loopback fixture, full container runner remains M4B | done |

## Content

| Feature | User path | Proof | Status |
|---|---|---|---|
| CVE pack loader | Toolbox → CVE pack | Embedded `index.json`; builder `--check`; Rust validation; digest; twelve curated entries (eight home: 4 cameras, 4 routers) | done |
| CVE pack signed update | Settings → CVE pack update | Signature/digest/old-app rejection and explicit install; no silent update | planned |
| CVE list filter | Toolbox → CVE pack | `filtered` hides entries/variants by Safe/Intrusive/Destructive; mode gate blocks before a socket | done |
| CVE runner | Toolbox → CVE pack → entry | Twelve entries (thirteen variants incl. Anpviz Intrusive) × vulnerable/patched/ambiguous fixtures; real HTTP engine; no redirects; live Safety Mode + cancellation hooks | done |
| Dry-run plan | Any active action | Shows target, argv, side effects and required mode; no fake success | planned |
| Radio lock | Toolbox → WiFi | Per-state async radio mutex serializes WiFi actions; active job cancellation flag/notify releases the job; `radio_lock_serializes_requests_and_cancellation_releases_the_job`; BLE verification/lab operations use a separate single-operation guard with cancellation | done |
| Teaching result card | CVE/Lab result | Expected vs observed, confidence, evidence hash, remediation, replay | planned |
| CVE evidence | CVE pack → result | Standard redacted evidence: statuses, content type, body SHA-256, labels; no body. Levels full/custom M4 | building |
| CVE run history | CVE pack → Recent checks | `cve_runs` 500-row retention; mode/target/status/confidence; storage tests | done |
| Nuclei templates | CVE Pack / Nuclei | Vendored/pinned templates; single user-downloaded template with digest, banned-string check and uncurated badge | planned |
| Arsenal | Toolbox → Arsenal | JSON store 0600; dedupe/import validation; SearchSploit metadata import; `arsenal.rs` integration tests | done |
| Wordlists | Toolbox → WiFi → Wordlists | Private 0600 local storage; import normalizes/dedupes UTF-8 lines, generate expands seeds with optional 0000–9999 suffixes (bounded 50k), preview and delete; `wordlist_normalization_dedupes_and_generation_is_bounded`, `wordlist_import_generate_preview_and_delete_caps_and_normalizes`; real import in `plan/sprint-07.md` | done |
| GeoMac | Toolbox → GeoMac | Offline SVG world map (no tile requests), map/table pins, search/category/cracked-only filters, manual pins, atomic JSON import with dedupe, masked KML/CSV export (0600 `create_new`, formula guard, explicit include-addresses opt-in), Apple WLoc request/response via fixed-argv HTTPS curl and private request file; `wloc_response_parses_matching_mac_and_skips_unknown_values`, `kml_and_csv_exports_escape_and_redact_by_default`, `import_validates_atomically_dedupes_and_accepts_alt_field_names`, `export_command_writes_file_and_day_formatting_is_correct`, `GeomacPage.test`, real app proof in `docs/proof/sprint-11-ble-geomac.md` | done |

## Lab

| Feature | User path | Proof | Status |
|---|---|---|---|
| Lab runner | Drawer → Lab | Rootless Podman `--internal --disable-dns` network, loopback-only published port, start/stop/restart/reset/replay, memory (no swap)/CPU/PID/nofile/tmpfs limits, target guard, nft link-local drop, orphan cleanup; `fake_podman_lifecycle_start_exploit_isolation_stop_restart_reset_replay`, `target_guard_rejects_public_host_and_gateway_targets`, `limits_are_bounded_by_manifest_minimum_and_host_budget`, `parsers_handle_ports_routes_and_fib_trie`, live pilot/php2shell/orphan tests in `src-tauri/src/lab.rs`, real proof `docs/proof/sprint-10-lab.md` | done |
| Lab catalog | Lab | Embedded `content/lab/catalog.json` and eleven lab manifests (`crucible.lab/v1`) validated in Rust and guards; tracks, tiers, recommended paths, destructive badges, hardware-incompatible labs hidden, runtime-missing labs show requirement; `embedded_lab_content_and_catalog_are_valid`, `catalog_hides_incompatible_labs_and_marks_runtime_missing_with_a_requirement`, `LabPage.test` | done |
| Pilot concept labs | Lab → Reflected XSS / SQL injection / Stack overflow | Original vulnerable/patched targets built from pinned bases; exploit runs in attacker container with target guard; vulnerable marker works, patched control holds, reset removes containers/network/volumes/ports and isolation probe passes; live tests `live_podman_pilot_vulnerable_patched_isolation_and_reset`, `live_podman_sql_injection_vulnerable_patched_isolation_and_reset`, `live_podman_stack_overflow_vulnerable_patched_isolation_and_reset`; `docs/proof/sprint-10-lab.md` | done |
| Tier 1 CVE labs | Lab → Log4Shell / Spring4Shell / PHP2Shell / Vite / React2Shell / Jenkins / Shellshock / vsftpd | Eight content entries with pinned vulnerable images or pinned-base build recipes, walkthrough/patch/detect/exploit/expected, destructive warnings and T1–T7 declarations; content guard `check_lab_content` rejects unsafe networks, unpinned refs, missing warnings/tests/guard/licences; PHP2Shell live start and cgroup containment proven; other Tier1 images not pulled/exercised on the reference host (residual) | done |
| Remaining concept labs | Lab → Web/Memory/Crypto/... | Stored/DOM XSS, CSRF, SSRF, auth/IDOR, deserialization and Tier 2/3 containers remain M5B | planned |
| Recommended path | Lab → Paths | Ordered track paths in `content/lab/catalog.json`, lab ids/tracks validated by Rust and guards, cards select labs; `embedded_lab_content_and_catalog_are_valid`, `LabPage.test` | done |
| Lab terminal | Lab → target shell | `podman exec -it` into the session's named target container through `TerminalManager::open_program`; output buffered replay-once, transcript captured; `live_podman_target_shell_pty_runs_inside_the_container`, `LabPage.test`, `terminal-buffer.test.ts` | done |
| Lab persistence | Lab → target | Marker written inside the disposable target; reset removes container, network, volumes and ports; live proof in `docs/proof/sprint-10-lab.md` | done |
| Lab authoring | Lab → Create lab | Template, target, attacker container, walkthrough, patch, detect, expected | planned |
| Lab package import | Lab → Import `.crucible` | Zip validation, checksum, signature, manifest review, no auto-start | planned |
| Lab package export | Lab → Share | Re-pack with checksums and signature; no upload | planned |
| Lab package trust | Settings → Lab packages | Signed key pin; unsigned requires global opt-in or one trust action | planned |
| Lab review | Lab → completed session | Transcript, exploit output, exploit source, patch/detection/target viewer, progress checklist, isolation report and session history; `fake_podman_lifecycle_start_exploit_isolation_stop_restart_reset_replay`, `LabPage.test`, `docs/proof/sprint-10-lab.md` | done |
| Lab replay | Lab → completed session → Replay | Hard reset of old session, fresh session and run id, `replayed_from` link, previous transcript/result kept and status replayed; `fake_podman_lifecycle_start_exploit_isolation_stop_restart_reset_replay`, `LabPage.test` | done |
| Lab learning tabs | Lab → entry | Briefing, Workbench, code viewer (exploit/patch/detect/target) and Review exist; hint ladder remains M5B | building |
| Exploit walkthrough | Lab → entry | Exploit source beside briefing, patch, detection and target build; expected marker/patched control/reset checks; `check_lab_content`, `LabPage.test`, embedded content for three pilots and eight Tier1 labs | done |
| Lab isolation | Lab | Default: `--internal --disable-dns`, no host/LAN route, no host mounts, no Podman socket, no privileged, no host network, unpinned image refused, `--cap-drop ALL`, `no-new-privileges`, loopback-only publish, nft link-local/gateway drop, container-netns low-port sysctl, orphan cleanup; `inspect_fields_guard`, live probe `live_podman_pilot...`, `check_lab_wiring`, `docs/proof/sprint-10-lab.md` | done |
| Image approval and pull | Lab → image plan | Pinned digest required; `--pull=never` at start; explicit digest review/confirmation records approval and runs `podman pull`; patched recipe shown when no pinned fixed image exists; `settled digest tests`, `bundled_tier1_image_plans_pin_digests_and_missing_patched_recipes_are_explicit`, `LabPage.test`, real pull in `docs/proof/sprint-10-lab.md` | done |
| Advanced local lab | Lab → Create lab → Advanced | Global opt-in; host-integrated badge; imported packages require `requires_advanced` + explicit trust | planned |
| Destructive lab | Lab → PHP2Shell (availability) | cgroup limits (512 MB, no swap, 128 PIDs, 1 CPU) contain a 1 GiB memory hog (`exit 137`, `memory.events oom 1/oom_kill 1`, container kept running); host MemAvailable stayed above 10% and load below 4×vCPU; `live_podman_php2shell_starts_and_cgroups_contain_a_memory_hog`, `docs/proof/sprint-10-lab.md` | done |
| Lab content licences | Lab content guard | `licensePolicy` enum, no CC BY-NC-SA content in GPL, pinned image digests, SEED link-only policy; `check_lab_content` and self-test | done |
| VM lab | Lab → VM entry | Optional QEMU/libvirt; user-supplied ISO checksum; snapshot revert | planned |

## BLE

| Feature | User path | Proof | Status |
|---|---|---|---|
| BLE scanner | Toolbox → BLE → Adapter and scan | BlueZ LE scan via `bluer` on an explicit action; Fast Pair-only default (`0xFE2C`), all-BLE requires privacy acknowledgement; payload/4 dBm RSSI dedupe; 24 h retention and history purge; masked addresses; `ad_parser_decodes_fast_pair_model_id_with_high_bit_and_truncated_is_error`, `normalization_hashes_payload_not_rssi_or_timestamp`, `schema_v8_database_migrates_to_v9_and_round_trips_ble_and_geomac`, `BlePage.test`, real BlueZ scan in `docs/proof/sprint-11-ble-geomac.md` | done |
| BLE advertisement parser | BLE → Device | AD structures and Fast Pair service data (discoverable Model ID incl. high bit, versioned account filter/salt/battery/LE Audio fields, unknown fields, malformed data returned as data); Bloom filter Google test vectors and probabilistic check without storing the key; `fast_pair_account_data_parses_filter_salt_battery_and_unknown_fields`, `bloom_filter_matches_google_cryptographic_test_vectors`, `filter_check_never_persists_and_rejects_bad_hex` | done |
| GATT explorer | Toolbox → BLE → Device / Simulator → Explore GATT | Read-only `GattTransport` service/characteristic tree with properties and bounded read values over BlueZ or the loopback simulator; never writes; `flag_mapping_lists_only_supported_properties`, `simulator_serves_services_and_rejects_unknown_characteristics`, `BlePage.test`, real app simulator tree in `docs/proof/sprint-11-ble-geomac.md` | done |
| Fast Pair model database | Toolbox → BLE → Fast Pair model database | Embedded 25 keyed models + 2,878-row catalog from WhisperPair (CC BY 4.0, attribution in notices), on-curve key validation, lookup/search, unknown model shown as unknown, missing key fails closed; `embedded_models_validate_keys_and_catalog_counts`, `model_lookup_resolves_keyed_catalog_and_unknown_ids`, `check_ble_content`; real app 0xF00000 lookup in proof | done |
| WhisperPair verification | Toolbox → BLE → Device / Simulator | Passive read-only model/firmware evidence in any mode; active public-key KBP probe gated to Intrusive/Destructive, decrypts and validates response, write-ACK-only is Inconclusive, pairing-mode advertisement blocks Vulnerable, missing model key stops before connect, cancellation; Google crypto vectors; `probe_verdicts_match_simulator_modes_and_never_store_key_material`, `pairing_mode_advertisement_blocks_vulnerable_verdict`, `missing_model_key_fails_closed_before_connect`, `cancellation_stops_a_silent_probe_promptly`, `probe_scope_writes_only_kbp_and_never_pairs_or_writes_account_key`, `BlePage.test`, real app simulator in proof | done |
| Fast Pair simulator | Toolbox → BLE → Fast Pair simulator | Loopback-only TCP Provider simulator with `vulnerable`, `patched`, `write_ack_only`, `no_model_id`, `account_only`, `extended_response`, `requires_bond` modes; provider-side ECDH/AES, salt replay rejection, passkey exchange, account-key validation without storage; `simulator_modes_drive_verdicts_and_reject_reused_salts`, `lab_chain_completes_bond_passkey_and_single_account_key_write`, `check_ble_wiring`; real app passive/probe/lab-chain proof | done |
| BLE privacy levels | Settings → BLE | A: no key persistence, lab HFP local; B: encrypted local keys, lab HFP local; C: encrypted keys + normal HFP + optional user-endpoint upload; not implemented in Sprint 11; account keys remain never persisted | planned |
| WhisperPair lab chain | Toolbox → BLE → Destructive mode + BLE lab target | Destructive-only single named lab target (10-minute expiry, cleared on Safety Mode drop and cancel on drop); simulator lab chain bond + passkey compare + one account-key write, scope gateway blocks passkey/account-key writes in verify scope and no flood API, keys zeroized and never stored/logged/exported, evidence shows `accountKeyPersisted: false`; `lab_chain_completes_bond_passkey_and_single_account_key_write`, `lab_chain_scope_writes_kbp_passkey_and_one_account_key_block`, `safety_levels_gate_passive_probe_and_lab_chain`, `lab_focus_is_single_target_and_expires`, `safety_drop_cancels_operations_and_clears_lab_focus`, `BlePage.test`, real app proof; real BlueZ pairing agent is a residual | done |
| HFP capture | BLE → Safety Mode (Lab/Destructive) | A/B: lab only, local file, no upload; C: normal/lab, explicit upload to user endpoint, TLS, audited; deferred to the next BLE lab sprint | planned |

## Dropped

| Feature | Why |
|---|---|
| VNC desktop | The host is already a desktop; extra XFCE/Xvfb adds dependencies without value |
| HID attacks | No USB device controller (`/sys/class/udc` absent) on the target laptop |
| USB Arsenal | Same reason |
| Android chroot/QEMU/UML | Native x86_64 tools are faster and use the real hardware |
| APK OTA/account | Linux package updates and GitHub releases replace them |
| Chrome-tabs/NeoLang/Xorg | Android terminal/UI subsystems, not part of the port |

## Expansion candidates

Filled from `research/upstream/feature-expansion.md` after review. Leading candidates:

- Project/workspace model: one folder per engagement, with targets, evidence,
  captures, and reports.
- Retest/diff: run the same checks before and after remediation, show fixed/
  still-vulnerable evidence.
- Report builder: Markdown/HTML/JSON with redaction, evidence hashes, and a
  timeline.
- Nuclei template manager: import, pin, verify, and show template provenance.
- WiFi 6/6E and channel-width controls; monitor-mode channel map.
- BLE advertisement history and GATT explorer (already listed).
- Remote sensor/agent: run a scan from a small remote box over SSH.
- CLI/agent mode: every feature reachable headlessly with `--json`.
- PCAP analysis: handshake/PMKID extraction without re-capturing.
- Credential vault: libsecret-backed, never plaintext, redacted logs.
- Safe-mode policy: block injection/WPS against the internal adapter and
  require explicit target ownership confirmation.
