# Sprint 15 proof — signed updates, release check, data cleanup and About

Date: 2026-12-17. Code: Sprint 15 feature commit `bea9b7a` and cleanup fix
`fe92e4f`. Host: Arch/Omarchy x86_64; headless Sway 1500x1800 with software
rendering for the real-app proof. All proof data is synthetic; no real device,
AP, headset, Fast Pair accessory or personal identifier was used.

## Gate

- `scripts/test.sh` green: guards self-test and guards (including new
  `check_update_wiring` and `check_data_cleanup_wiring` self-tests), license
  audit self-test and clean audit, package audit self-test and clean audit,
  `sign_update.py --self-test`, `update_audit.py --self-test` and clean audit,
  ESLint `--max-warnings 0`, Vitest, warning-free Vite build, rustfmt, clippy
  `-D warnings`, Rust tests and Lean models. Gate wall time: **31.684 s**
  warm after the release build (`/tmp/opencode/proof-s15-gate-final.log`,
  exit 0).
- Tests: **422 Rust passed + 13 ignored + 248 frontend = 670 passing tests**
  (32 Vitest files, 248 tests; +15 Rust and +13 frontend over Sprint 14).
  Vite build warning-free: main `487.53 kB` (gzip `139.28 kB`), `en` chunk
  `32.12 kB`, `pt-PT` chunk `36.37 kB`, `SettingsPage` chunk `26.10 kB`.
- Final release build `npx tauri build --no-bundle` in 2m49.495s:
  binary wire `14,204,904` bytes SHA-256
  `497243e36ebe1a210c3881024c189fa5d7f13ac28464edebf40608052bfa8e9f`;
  helper `2,977,768` bytes SHA-256
  `d7c47197d7a4c4525dd0b8ac804a0f6e378a1dde1a38b9e3eb74afaca0613c00`.
- GitHub Actions CI: run **50161272268** green in 4m18s on feature commit
  `bea9b7a`; run **50165461192** green in 6m17s on cleanup fix commit `fe92e4f`;
  run **50170634018** green in **4m38s** on proof commit `db463fc`.

## Signed update channel

- Pinned update public key: `19f2e1f68d653eb7007eeaa5133fc5c5558e148e3b9fdd2bc2073166ce8a93b2`
  (fingerprint `bd26765bad87c30b`), compiled into `src-tauri/src/updates.rs`.
  The Ed25519 private key lives only outside the repository in the private
  owner key directory and is never committed.
- Envelope schema `crucible.signed-update/v1`: base64 payload, payload SHA-256
  and hex Ed25519 signature over the exact payload bytes. Unknown fields are
  denied; envelope/payload sizes are capped; invalid base64/hex, digest
  mismatch, wrong schema, unknown key and invalid signature are rejected.
- Release manifest: `packaging/update/release.json` (829-byte payload,
  SHA-256 `e8bbe411a8c4b799a70ad93ef386d87af7ede282b757df8c26e390ac4b2f0ec0`),
  payload `packaging/update/release.payload.json` SHA-256
  `d8f887a89090766822f06876d9ff9de49f04f7e0b4656e6016e29827989e6881`, public
  key `packaging/update/release.pub.pem`. `update_audit.py` verifies the key
  match, OpenSSL signature, payload equality, schema, version, dates, notes,
  HTTPS GitHub Releases asset URLs (no query/fragment/userinfo), checksums,
  sizes and `artifacts/` when present; its self-test tampers payload, signature,
  key and schema.
- Automated tests: `pinned_update_key_is_valid_and_stable`,
  `signed_envelopes_verify_and_reject_tampering_and_bad_schema`,
  `release_envelope_parses_newer_current_and_older_versions`,
  `release_manifest_rejects_bad_urls_checksums_sizes_notes_and_duplicates`,
  `release_check_uses_fixed_https_url_and_hardened_curl_arguments`,
  `version_comparison_is_numeric`.

## Signed CVE pack update

- Feature: local signed `crucible.cve-pack-update/v1` envelope; preview is
  read-only; install requires `confirmed: true` and a strictly newer pack
  version; payload is written privately (`0600`, `create_new`) under
  `~/.local/share/crucible/cve-pack/` and recorded in schema v12
  `cve_pack_updates`; active pack is re-verified on load with embedded fallback
  on tamper/missing file; reset restores bundled and removes the installed
  file; `cve_pack`, `cve_run` and Home Audit use the active pack. No network
  fetch or background install exists.
- Automated tests: `signed_pack_update_previews_installs_and_resets_without_silent_changes`,
  `installing_a_newer_pack_replaces_the_previous_update_file`,
  `pack_update_rejects_bad_signature_old_app_wrong_schema_non_newer_and_tamper`,
  `pack_update_preview_rejects_relative_symlink_and_oversized_paths`,
  `schema_v11_database_migrates_to_v12_and_round_trips_cve_pack_updates`,
  `CvePackUpdatePanel`/`useSettingsLifecycle` tests.
- Proof update signed for the real app: derived from the embedded 12-entry
  pack with `packVersion 2026.12.2`, `publishedAt`/`sourcesFetchedAt
  2026-12-17`; payload SHA-256
  `ddb1f22463d8a4d74b52ff99c0415d9f1e4b3c99160dc3157b4054d94f33a207` (62,677
  bytes), envelope SHA-256
  `7ddc310f1d527e2f1a26d356439ced484c6541135c54bdf3c2f355f95ef4e002`.
- Real app: Settings → CVE pack updates → path `/tmp/u.json` → **Preview
  update** showed Verified update 2026.12.2 → 2026.12.1, 12 entries, 13
  variants, 61.2 KiB, requires app 0.1.0, signer `bd26765bad87c30b`, pack
  SHA-256. After ticking the explicit confirmation and choosing **Install
  signed update**, the card showed `Installed update` / `Version 2026.12.2` /
  signer fingerprint, and the notice `CVE pack update 2026.12.2 installed from
  the signed file.` SQLite row: `pack_version=2026.12.2`, 12 entries, 64-hex
  digest, 128-hex signature, 64-hex pinned key, file
  `pack-2026.12.2-ddb1f22463d8-0.json`; directory `0700`, file `0600` 62,677
  bytes. **Restore bundled pack** returned `Version 2026.12.1` with notice
  `CVE pack restored to the bundled version 2026.12.1.`; `cve_pack_updates`
  count 0 and the installed file was removed.
- Screenshots: `docs/screenshots/m7-cve-update-preview.png`,
  `docs/screenshots/m7-cve-update-installed.png`,
  `docs/screenshots/m7-cve-update-reset.png`.

## App release check

- Backend `app_update_check` runs fixed-argv `curl` (scrubbed environment, no
  shell, `--proto =https`, `--fail`, `--tlsv1.2`, `--max-time 20`,
  `--max-filesize 131072`) against the fixed URL
  `https://raw.githubusercontent.com/Santolass06/crucible/main/packaging/update/release.json`.
  It verifies the pinned envelope, parses the manifest and compares numeric
  versions; it writes nothing, downloads no assets and runs no pacman/sudo.
- Real app: Settings → App updates → **Check for updates** fetched the live
  signed manifest after the feature commit was pushed and rendered **Latest
  signed release: 0.1.0**, **Current 0.1.0**, **Up to date**, published
  `2026-12-17`, manifest digest `d8f887a890907668...`, signer
  `bd26765bad87c30b`, release notes and asset
  `crucible-0.1.0-1-x86_64.pkg.tar.zst` (6,889,748 bytes, SHA-256
  `211f23f9b5ad5aee267e2850324aada850adab42edc7155142d356a8fc532e46`); no
  download or install command appeared because the version is current.
- Screenshot: `docs/screenshots/m7-app-update.png`.

## Delete local data

- Backend `data_inventory` is read-only and reports categories/bytes/files and
  row counts with home-relative display paths. `data_delete_all` requires the
  literal confirmation `DELETE`, refuses while normal jobs, a CVE check or a
  Home Audit are active, clears every SQLite table and FTS index
  (`wipe_all`), checkpoints/truncates WAL and VACUUMs, removes app-owned
  data/state/config entries without following symlinks, resets settings in
  memory and removes `settings.json`, recreates private directories and never
  invokes pacman/sudo or touches system tools.
- Automated tests: `inventory_reports_categories_counts_and_totals_without_home_paths`,
  `delete_all_requires_literal_confirmation_and_clears_rows_files_and_settings`
  (rejects lowercase, keeps an outside symlink target, asserts exact removed
  file count, asserts deleted project text is absent from DB/WAL files),
  `delete_all_refuses_while_jobs_audits_or_cve_checks_run`,
  `DataCleanupPanel`/`useSettingsLifecycle` tests,
  `check_data_cleanup_wiring` self-test.
- Real app synthetic state: 13 files / 969.9 KiB across 9 categories, 2
  projects, 1 job, 1 GeoMac pin, 0 audits / CVE runs / lab sessions / lab
  packages / BLE devices. Typed `DELETE`, ticked the acknowledgement;
  **Delete everything** returned to the first-run terms gate. After cleanup:
  settings `settings.json` removed; data/state dirs recreated `0700`; all
  synthetic files/directories gone (reports, handshakes, ble, lab, msf,
  payloads, geomac, cve-pack, jobs log); SQLite counts: projects 1 (Scratch),
  jobs/audits/cve_runs/geomac_pins/cve_pack_updates/ble_hfp_recordings/
  lab_packages all 0; no `Synthetic` bytes remain in
  `crucible.sqlite3`, `-wal` or `-shm`; after re-accepting terms the cleanup
  notice reported `Deleted 10 files (411 B) and 3 rows. Settings were reset;
  the first-run terms gate is back.` (see `m7-cleanup-notice.png`)
- Screenshots: `docs/screenshots/m7-cleanup-inventory.png`,
  `docs/screenshots/m7-cleanup-confirmed.png`,
  `docs/screenshots/m7-after-cleanup.png`,
  `docs/screenshots/m7-cleanup-notice.png`.

## About/licenses

- Backend `about_documents` embeds `LICENSE` (35,149 bytes, SHA-256
  `3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986`),
  `ATTRIBUTION.md` (660 bytes, `bcaebbad...`), `THIRD-PARTY-NOTICES.md` (4,931
  bytes, `80886833...`) and `TERMS.md` (4,279 bytes, `018113ce...`) and returns
  upstream StrykerOSS, commit `7590566`, URL and GPL-3.0-only.
- Automated test: `about_info_embeds_the_repository_legal_documents_and_upstream_commit`;
  `SettingsPage.test` verifies upstream details and embedded documents render.
- Real app: Settings → About shows upstream `StrykerOSS · commit 7590566`,
  embedded legal/license document summaries and full `GPL-3.0` license text.
- Screenshot: `docs/screenshots/m7-about.png`.

## Defects caught and fixed in Sprint 15

1. Release asset URL validation accepted a query string on a signed GitHub
   Releases asset URL (exposed by the manifest mutation test before commit);
   fixed to reject `?` and `#` in addition to userinfo/HTTP/wrong host.
2. Real-app cleanup notice showed swapped counts (`411 files (10 B)` instead of
   `10 files (411 B)`): the removal scanner returned `(files, bytes)` in the
   opposite order from the caller. Replaced the tuple with a named
   `ScanTotals { files, bytes }` struct, fixed the report and strengthened the
   unit test to assert exact removed file count and non-trivial bytes.
3. During implementation the CVE pack install read the previous update row
   after replacing it, which would have left stale update files; fixed to
   capture the previous row before replacement and covered by
   `installing_a_newer_pack_replaces_the_previous_update_file`.

## Residuals and limits

- App release check reads the signed manifest from the repository `main`
  branch at a fixed HTTPS URL rather than the GitHub Releases API; the manifest
  itself lists GitHub Releases asset URLs. It never downloads or installs a
  package, does not verify the built package's own signature, and the v0.1.0
  package predates Sprint 15 (the proof used the release binary built from
  `fe92e4f`; packaged clean-install proof remains the Sprint 14 artifact).
- CVE pack updates are local signed files only; there is no remote pack fetch,
  automatic polling or background install. The signing private key is not in
  the repository and must be kept offline by the owner.
- Delete-everything clears Crucible SQLite rows and app-owned data/state/config
  entries and recreates empty private directories; the SQLite schema files
  remain (empty, vacuumed/checkpointed). WebKitGTK runtime data under
  `$XDG_DATA_HOME/com.santolass.crucible` (WebKitCache/CacheStorage/HSTS salt
  files) and the shared Mesa shader cache under `$XDG_CACHE_HOME` are
  browser/GPU caches outside Crucible's data directories and are not touched.
  System tools/packages are never removed.
- Logs page/full audit and evidence-level UI, Nuclei template manager, teaching
  review bundle, advanced/VM labs, destructive home-audit content and
  default-credential attempts remain planned/post-v0.1.0 work. Non-core module
  pages remain English.
- Prior hardware/tool residuals (physical HFP/WhisperPair/WLoc, absent real
  Metasploit/Hydra/Cameradar/Nuclei/SearchSploit/hashcat, Tier 1/2 image
  pulls, physical RF/WPS/shared adapter, host-wide install/polkit agent) remain
  as recorded in `plan/CONTEXT.md` and `plan/limits.md`. The 100x/zero-bug
  proof was rerun after Sprint 15 and is recorded at the end of
  `plan/limits.md` (measured on `179b62f`; 670 passing tests = 422 Rust + 248
  frontend; 300 normal / 467 lock Rust packages; 144 app libraries / 5 helper;
  fresh v4-to-v12 first migration 142 ms window / 1268 ms paint, warm schema
  v12 143-189 ms window / 1295-1389 ms paint; gate 18,965-31,127 ms; release
  build 210,670 ms; historical defects 41; CI run 50209716258 green in 6m23s
  on proof commit `76da1b1`).

## Reproduce

```sh
scripts/test.sh
python3 scripts/sign_update.py --self-test
python3 scripts/update_audit.py --self-test
python3 scripts/update_audit.py
python3 scripts/package_audit.py --self-test
python3 scripts/package_audit.py
npx tauri build --no-bundle
```
