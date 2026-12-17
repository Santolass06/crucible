# Sprint 13 proof — M5B lab exploit library, `.crucible` packages and capability gates

Date: 2026-12-17. Code: Sprint 13 working tree on the Arch/Omarchy reference
host (x86_64, 16 GB RAM, rootless Podman 6.2.1 with the pinned Python image
local). Headless Sway 1500x1800 software rendering ran the release binary
with ephemeral state under `/tmp/crucible-s13-state`. No Tier 2 product image
was pulled during this proof; the six new concept labs were built and run
live with Podman. No real device was contacted.

## Gate and release

- `scripts/test.sh` green: guards self-test and clean guards, ESLint
  `--max-warnings 0`, Vitest, Vite build, rustfmt, clippy `-D warnings`, Rust
  tests and Lean models (2m33.820s on the final run).
- CI: run **49953438999** is green in **5m2s** on commit `ab7bcea`. The first
  CI run (49952587608 on `6636b46`) caught one test-portability defect: the
  fake-Podman catalog test assumed all 29 labs were visible, while the 2-CPU
  CI runner's budget correctly hid heavy labs (28 shown). The test now
  compares the catalog against `entry_from_manifest` for the actual host
  budget; re-run and CI are green. CI run 49954304581 was green in 4m35s on
  `692526f`. CI run 49955023037 on doc-record commit `06a2ca2` then exposed a
  pre-existing probabilistic BLE test: `passkey_and_account_key_blocks_validate_type_and_lengths`
  used `AccountKey::generate()` and asserted a wrong-key decrypt failed, but
  with random bytes the wrong-key plaintext starts with 0x04 or 0xFF with
  probability 1/128. The test now uses a fixed account key; CI run
  **49955744520** is green in **3m53s** on `6e09ac5`.
- Tests: **633 passing** = 403 Rust passed (13 ignored) + 230 frontend passed
  (29 files). New tests include 29-lab content validation, capability gates,
  package export/preview/signature/tamper/traversal/oversize/checksum/trust,
  authoring, multi-lab selected install, schema v10→v11 migration and a live
  ignored Podman test for the six new concept labs.
- Release build `npx tauri build --no-bundle`: warning-free, 2m43.664s,
  binary `src-tauri/target/release/crucible` 13,993,448 bytes SHA-256
  `50b32e521a4cddbca1458a592100d71d7ed4d3527b8933b79e7e0b6ef0468c89`;
  helper 2,977,768 bytes SHA-256
  `d7c47197d7a4c4525dd0b8ac804a0f6e378a1dde1a38b9e3eb74afaca0613c00`.
  Vite main chunk 478.96 kB (gzip 137.75 kB, under the 500 kB warning
  threshold), lazy `LabPage` 32.58 kB (gzip 8.68 kB), `SettingsPage` 10.78 kB
  (gzip 2.81 kB), zero Vite warnings.

## Automated proof

### Content and capability gates

- 29 embedded labs validate and embed every file: the original 11 plus
  `stored-xss`, `dom-xss`, `csrf`, `ssrf`, `auth-idor`, `deserialization`,
  `nextjs-middleware`, `tomcat-partial-put`, `struts2-s2-045`,
  `ofbiz-auth-bypass`, `gitlab-file-read`, `teamcity-bypass`,
  `weblogic-console`, `sambacry`, `heartbleed`, `erlang-ssh`,
  `wordpress-wp2shell` and `tomcat-tribes`. Catalog paths cover Web & API,
  Network & Infrastructure, Crypto & Identity and Memory & Binary.
- Every new lab has `lab.json`, README, patch notes, detection notes,
  `expected.json`, original exploit with `assert_target_allowed`/token/CIDR
  guard, and `target/Containerfile` (plus nested target files where needed).
  `target/Containerfile` backed builds use pinned bases and per-variant pinned
  `baseImage`/`patchedBaseImage` where versions differ.
- `embedded_lab_content_and_catalog_are_valid` asserts the new ids, a
  destructive lab and a non-redistributable user-supplied lab.
- `manifest_validation_rejects_unsafe_or_incomplete_labs` and
  `capability_gates_validate_user_media_licensing_and_patched_bases` reject
  unsafe network flags, unpinned bases, CC BY-NC-SA text, missing warnings/
  tests, mismatched expected limits, user-supplied media marked
  redistributable, missing licence notice, non-redistributable targets not
  declared user-supplied, non-image user-supplied targets and patched base
  images without `ARG BASE_IMAGE`.
- `capability_gates_hide_heavy_labs_and_gate_user_supplied_media` shows
  GitLab is visible on a 16 GB host budget and hidden on an 8 GB host,
  arm64 hides amd64-only images, TeamCity plans never pull, `pull_image`
  refuses user-supplied media, `lab_start` refuses before the licence notice
  hash is acknowledged, and acknowledgement unlocks the detailed view.
- `target_file_names_are_relative_and_flat_or_nested_without_traversal`
  covers safe nested names and rejects `..`, absolute paths, backslashes and
  spaces. `lab_directory_loader_round_trips_embedded_content_and_rejects_extras`
  loads an installed nextjs lab from private files and rejects extra files.
- Schema v11 adds `lab_packages`, `lab_trusted_keys` and `lab_media_acks`;
  `schema_v10_database_migrates_to_v11_and_round_trips_packages_trust_and_media_acks`
  migrates v10, preserves projects, and round-trips package rows, signer key
  pinning and media acknowledgements, including rejection of malformed
  signed rows.

### Live concept labs (real rootless Podman)

`cargo test --manifest-path src-tauri/Cargo.toml --lib live_podman_new_concept_labs_vulnerable_patched_isolation_and_reset -- --ignored --nocapture`
passed in 50.56 s for all six new concept labs: **stored-xss, dom-xss, csrf,
ssrf, auth-idor, deserialization**. For each lab the test built the pinned
Python-base vulnerable and patched images offline (`--no-cache
--pull=never`), started the target on an internal lab network, verified the
target-only exploit produced the expected marker on the vulnerable variant,
ran the isolation probe (gateway/public/metadata/DNS blocked, capabilities
dropped, no host mounts/socket, no privileged/host network, loopback publish,
memory/PID limits), verified reset removed containers/network/volumes and
closed ports, then started the patched control, confirmed the marker was
absent and the target stayed healthy, and reset it. One defect was caught in
this live run before the final gate: the deserialization exploit lacked
`base64`/`pickle` imports; fixed and re-run green. A second defect was caught
by CI before the final CI record: the fake-Podman catalog assertion assumed
all 29 labs fit every host; CI's 2-CPU runner correctly hid heavy labs, so the
test now derives expected visibility from the host budget.

### `.crucible` packages and authoring

- `export_and_preview_round_trip_without_auto_starting` exports a lab zip,
  previews manifest/lab/files/SHA-256 and confirms nothing is installed or
  started by export/preview.
- `signed_package_requires_pinned_signer_key_and_rejects_tampering` proves
  an Ed25519-signed package reports signed with a 64-hex signer key, refuses
  import until the key is explicitly pinned, ignores a failed validation so
  nothing is installed, pins on `pin_signer`, and that tampering a README
  fails checksum/signature validation.
- `unsigned_package_needs_global_policy_or_one_time_trust` proves unsigned
  import is refused without global policy or one-time trust, installs with
  explicit trust, writes 0600 package files and marks the row imported.
- `package_validation_rejects_traversal_bombs_bad_checksums_and_extra_files`
  rejects `../escape`, absolute paths, symlink/extra files, changed bytes
  with stale checksums, oversize entries and a `minAppVersion` above the
  current build.
- `multi_lab_packages_install_only_selected_labs` builds a two-lab package,
  imports only the selected lab and leaves the other uninstalled.
- `authoring_creates_edits_validates_and_exports_a_lab` creates a draft,
  loads it through the lab catalog path, saves a valid README edit, rejects
  `../escape` and a changed `.json` mismatch, exports a signed package,
  previews it and removes the package.
- `signing_identity_is_private_and_stable` proves the local Ed25519 signing
  key is stable and private 0600.
- Guards: `check_lab_content` expects 29 labs and validates user-supplied
  media/licence/patched-base rules; `check_lab_wiring` requires
  `patched_base_image`, `user_supplied_media`, `is_lab_media_acknowledged`
  and never-pull/redistribute tokens; `check_lab_package_wiring` self-tests
  catch a missing package module's size caps, Ed25519 verification,
  `create_new` and unsigned policy tokens, plus content self-tests catch
  user-supplied/redistributable and missing-notice mutations.
- Frontend: `LabPage.test` covers the Safety Mode separation, catalog/filters,
  user-supplied media notice/acknowledgement and start disabling, authoring
  create/save/export, import inspect/pin/install, editable draft files and the
  no-upload copy; `SettingsPage.test` covers the default-off unsigned policy
  toggle and disabled-while-saving state; `model.test` covers new fields.

## Real app proof (headless Sway release binary)

State: fresh `/tmp/crucible-s13-state`, settings initial `safety_mode=safe`,
`terms_accepted_version=2026-12-14`, `ble_privacy_level=a`,
`allow_unsigned_lab_packages=false`; SQLite `PRAGMA user_version = 11`. The
app opened with the Lab page showing 4 recommended paths, 29 labs and the
host/runtime summary (arch amd64, Podman 6.2.1, 12 CPUs, 15,622 MB total).

1. **User-supplied licensed media gate.** Filtering the catalog by
   `teamcity` showed the TeamCity lab and the detail panel displayed the
   “User-supplied licensed media” notice with the proprietary JetBrains text,
   a no-pull plan note (“load this pinned image from your own media; Crucible
   never pulls or redistributes it”), no Approve & pull button, and Start
   disabled. Clicking **Acknowledge licence and local media** wrote a
   `lab_media_acks` row for `teamcity-bypass` with the SHA-256 of the notice
   text (`d3c244a25ade24bb93fc15ebedf343e33ab38e0e8e9e952023ea39d20f66dec6`),
   and the panel switched to “Licence acknowledged”. Screenshot
   `docs/screenshots/m5b-lab-user-media.png`.
2. **Authoring.** In Lab → Authoring and .crucible packages, the create form
   produced an authored draft from the UI, wrote its private files under
   `data/crucible/lab/installed/<id>/0.1.0/` and inserted an `authored` row
   in `lab_packages`; the catalog count rose from 29 to 30. Selecting the
   draft showed Source authored, Signature unsigned, the editable file
   buttons (`lab.json`, `README.md`, `patch.md`, `detect.md`, `expected.json`,
   `exploit/exploit.py`, `target/Containerfile`, `target/app.py`), the code
   viewer and the expected marker `CRUCIBLE_AUTHOR_MARKER`. Editing
   `README.md` and clicking **Validate and save file** updated the authored
   package digest in `lab_packages` and showed the new content.
3. **Signed export.** Clicking **Export .crucible (no upload)** produced
   `data/crucible/lab/exports/<id>-1.0.0-1a2819f6c85.crucible` (private 0600;
   `lab/signing.key` private 0600, 65 bytes) and the UI notice showed the
   exported path, SHA-256 prefix and signed fingerprint. Screenshot
   `docs/screenshots/m5b-lab-authoring.png`.
4. **Package preview, signer pin and import.** Pasting the exported package
   path and clicking **Inspect package** displayed the manifest title,
   version 1.0.0, author, license, `Signature: signed`, signer fingerprint
   `21129202024c6573`, “key not pinned”, `Minimum app 0.1.0`, runtime podman,
   11 files, SHA-256 prefix, the selectable lab row and the “Pin this signer
   key for Local Author” checkbox. Checking pin and clicking **Install
   selected labs (do not start)** inserted the `imported` signed row with the
   full public key and a `lab_trusted_keys` row; nothing was started.
   Screenshot `docs/screenshots/m5b-lab-package-preview.png`.
5. **Settings policy.** Settings → Lab packages showed “Signed or trust
   once”, the default-off “Allow unsigned packages globally” checkbox and
   the no-upload note. Toggling it wrote
   `"allow_unsigned_lab_packages": true` to `settings.json`; screenshot
   `docs/screenshots/m5b-settings-lab-packages.png` (off) and
   `m5b-settings-unsigned-on.png` (on). Settings JSON remained private 0600.

## Screenshots

- `docs/screenshots/m5b-lab-authoring.png`
- `docs/screenshots/m5b-lab-user-media.png`
- `docs/screenshots/m5b-lab-package-preview.png`
- `docs/screenshots/m5b-settings-lab-packages.png`
- `docs/screenshots/m5b-settings-unsigned-on.png`

No screenshot contains the user's username, home path, MAC, SSID or other
personal data; OCR was checked for the local username and home path.

## Residual

- Tier 2 CVE images/exploits beyond the six live-proven concept labs were not
  pulled or run live on the reference host; the content is pinned/guarded and
  follows the Tier 1 precedent. WebLogic, SambaCry and Heartbleed keep
  documented patched recipes (`patch.md`) instead of published pinned patched
  images; TeamCity and WebLogic require user-supplied licensed media and never
  pull. SambaCry/Heartbleed/Erlang/WordPress/Tomcat builds were not built
  live.
- Heavy labs are hidden on hosts below their default limit (GitLab 6 GB/4 CPU
  on the 8 GB budget test); on the 16 GB reference host GitLab is visible.
  No external image pulls were exercised.
- Imported/authored labs are selected as the latest installed version per
  lab id; side-by-side multiple versions are not shown in the catalog.
- Advanced host-integrated local labs (host mounts/privileged/host network/
  Docker socket/unpinned images) remain out of scope and refused.
- The 100x/zero-bug proof was rerun after Sprint 13 and is recorded at the end
  of `plan/limits.md` (measured on `a6da411`; 633 passing tests; fresh v4→v11
  migration first run 175 ms window / 1206 ms paint, warm v11 133-153 ms
  window / 1186-1222 ms paint). The new Ed25519 package dependency adds
  `ed25519-dalek`, `ed25519`, `curve25519-dalek`, `curve25519-dalek-derive`
  and `fiat-crypto` (300 normal Rust packages / 467 lock packages) to the TCB.
  No claim of universal correctness or security ratios is made. CI run
  50036841899 is green in 4m58s on proof commit `9b92ded`.
