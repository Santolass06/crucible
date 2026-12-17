# Sprint 13 — M5B lab exploit library, `.crucible` packages and capability gates

Status: implemented, gate-green (proof in `docs/proof/sprint-13-lab-library.md`)
Mode: gate-driven; content, backend, guards and proof first, UI last

## Goal

Complete the launch lab library and the sharing surface: the remaining six
concept web labs, the twelve Tier 2 CVE labs with original annotated exploit
code and patch/detection material, capability gates for RAM/CPU/architecture,
user-supplied media and licensing, and `.crucible` lab authoring, test,
export, preview, signature verification, key pinning and import. No proprietary
image is redistributed or pulled by Crucible, and no package is uploaded or
started automatically.

## Scope

- Lab content (29 embedded labs):
  - Six remaining concept web labs built from the pinned Python base:
    stored XSS, DOM XSS, CSRF, SSRF, auth/IDOR and deserialization; original
    vulnerable/patched code under one Containerfile `VARIANT` build arg and
    original exploit scripts with the target guard.
  - Twelve Tier 2 CVE labs: Next.js middleware (build 15.2.2/15.2.3), Tomcat
    partial PUT (build 9.0.97/9.0.99), Struts2 S2-045 (pinned 2.3.30/2.3.32),
    OFBiz auth bypass (pinned 18.12.10/18.12.15), GitLab file read (pinned
    19.3.1/19.4.1, heavy 6 GB/4 CPU gate), TeamCity bypass (pinned user-supplied
    2023.11.3/2023.11.4), WebLogic console (pinned user-supplied 12.2.1.3 with
    documented patched media recipe), SambaCry (pinned 4.6.3 with patched
    recipe), Heartbleed (pinned 1.0.1c with patched recipe), Erlang/OTP SSH
    (build 27.3.2/27.3.3 with per-variant pinned base), WordPress wp2shell
    (single-container Debian build with WordPress 6.9.4/6.9.5) and Tomcat
    Tribes (build 9.0.116/9.0.117 with cluster config).
  - Content catalog paths for Web & API, Network & Infrastructure, Crypto &
    Identity and Memory & Binary; every lab has `lab.json`, README, patch,
    detection, expected outcomes, target guard exploit and pinned target
    inputs.
- Capability gates:
  - `lab_content.rs`: optional `requires.userSuppliedMedia` + licence notice;
    non-redistributable targets must be declared user-supplied and user-supplied
    media requires a licence notice, image target and never-pull plan;
    optional `target.patchedBaseImage` for per-variant build bases with
    `ARG BASE_IMAGE`; nested safe target files; owned `LabContent` for
    embedded and installed labs.
  - `lab.rs`: memory/CPU/architecture gates hide incompatible and heavy labs
    (GitLab hidden on an 8 GB host); user-supplied media plans never pull;
    `pull_image` refuses user-supplied media; `lab_start` refuses until the
    licence notice hash is acknowledged in `lab_media_acks`; `lab_acknowledge_media`
    records the acknowledgement; build labs select per-variant bases and pass
    `BASE_IMAGE`.
  - Schema v11: `lab_packages`, `lab_trusted_keys`, `lab_media_acks`; v10→v11
    migration preserves rows.
- `.crucible` packages and authoring (`lab_package.rs`):
  - Multi-lab zip format `crucible.lab-package/v1` with `manifest.json`,
    `labs/<id>/...`, `checksums.sha256`, optional `signature.ed25519`.
  - Import validation: size/entry/expansion caps, no absolute/`..`/backslash/
    control names, no symlinks, duplicate rejection, checksum completeness and
    match, strict manifest/min-app/runtime validation, full lab content
    validation, Ed25519 verification over checksums, pinned signer keys per
    author, explicit key pin, unsigned policy from settings or one-time trust,
    selection of labs, private 0600 `create_new` install, no auto-start, no
    exec/upload.
  - Authoring: `lab_author_create` writes a pinned-base original draft into
    private installed storage with an editable file set; `lab_author_save_file`
    validates the whole lab in memory before writing; authored labs appear in
    the catalog, run in the normal lab network and test card be edited; export
    repacks with fresh checksums and an optional local Ed25519 signer key
    (`signing.key`, private 0600).
  - UI: authoring section in LabPage (create draft, installed package list,
    export with signed toggle, inspect/import preview with lab checkboxes,
    unsigned trust and signer pin), editable draft editor, user-supplied media
    notice/acknowledgement and no-pull badges, Settings global unsigned policy.
- Guards: `check_lab_content` expects 29 labs and validates user-supplied
  media/patched base gates; `check_lab_wiring` requires per-variant base,
  licence acknowledgement and never-pull; new `check_lab_package_wiring` with
  self-tests for validation, signing, private installs, unsigned policy,
  authoring commands, UI copy and storage/settings wiring.

## Non-goals

- Live pulling/running every Tier 2 product image on the reference host;
  new concept labs are live-proven vulnerable/patched/isolation/reset, Tier 2
  images are pinned/guarded content with explicit pull/patched residuals.
- Advanced host-integrated local labs (global opt-in, privileged/host mounts);
  the default guard still refuses all advanced flags.
- Multiple versions of the same lab installed side by side in the catalog;
  latest installed version is selected. Multi-lab packages install only
  selected labs.
- Downloaded CVE pack updates and signed update verification.

## Contracts

- No proprietary image is redistributed or pulled: user-supplied media labs
  have `licenses.redistributable=false`, `requires.userSuppliedMedia=true`, a
  licence notice, no pull plan and start only after acknowledgement and local
  pinned image presence.
- Heavy labs are hidden when host memory budget is at or below the lab's
  default memory requirement plus CPU/arch checks.
- `.crucible` packages are data only: validated before install, private 0600
  files, no execution, no network, no upload, no automatic start; unsigned
  packages require the global policy or one-time trust; signed packages require
  a pinned signer key or explicit pin; invalid signature/checksum/traversal/
  symlink/extra file refuses installation.
- Authoring validates every edit in Rust before writing; authored labs keep
  the same build/start/exploit/patched-control/reset path as embedded labs.
- Schema v11 migrates v10 preserving sessions, images, BLE, GeoMac and HFP
  rows.

## Proof

- Gate: `scripts/test.sh` green in 2m33.820s; **403 Rust passed + 13 ignored
  + 230 frontend = 633 passing tests**; main bundle 478.96 kB (under 500 kB),
  `LabPage` 32.58 kB, `SettingsPage` 10.78 kB, zero warnings.
- CI: run 49953438999 green in 5m2s on `ab7bcea`. The first run 49952587608 on
  `6636b46` failed because the fake-Podman catalog test assumed all 29 labs
  were visible on the 2-CPU CI runner; fixed to compare against the actual
  host-budget visibility and re-run green. The live concept test caught one
  pre-gate defect: missing `base64`/`pickle` imports in the deserialization
  exploit. CI record run 49954304581 is green in 4m35s on `692526f`. A later doc-only
push exposed a pre-existing probabilistic BLE test (random account key with a
wrong-key decrypt assertion at 1/128 probability); fixed to a fixed account
key in `6e09ac5` and CI run 49955744520 is green in 3m53s.
- Release build `npx tauri build --no-bundle` warning-free in 2m43.664s:
  binary 13,993,448 bytes SHA-256
  `50b32e521a4cddbca1458a592100d71d7ed4d3527b8933b79e7e0b6ef0468c89`;
  helper 2,977,768 bytes SHA-256
  `d7c47197d7a4c4525dd0b8ac804a0f6e378a1dde1a38b9e3eb74afaca0613c00`.
- Automated: 29 embedded labs valid; capability gate tests; package
  export/preview/signature/tamper/traversal/oversize/checksum/trust tests;
  authoring create/edit/export/remove; multi-lab selected install; v10→v11
  migration; live Podman test for the six new concept labs vulnerable,
  patched, isolation and reset (50.56 s; one defect caught and fixed before
  the final gate: missing `base64`/`pickle` imports in the deserialization
  exploit).
- Real app: headless Sway release binary proof in
  `docs/proof/sprint-13-lab-library.md`; TeamCity licence acknowledgement
  (`lab_media_acks` row), authored draft created/edited/exported signed,
  package preview with signer fingerprint/pin and import row, Settings
  unsigned policy toggled; screenshots `m5b-lab-authoring.png`,
  `m5b-lab-user-media.png`, `m5b-lab-package-preview.png`,
  `m5b-settings-lab-packages.png`, `m5b-settings-unsigned-on.png`.

## Residual

- Tier 2 CVE images/exploits beyond the six live-proven concept labs were not
  pulled or run live on the reference host; WebLogic, SambaCry and Heartbleed
  retain documented patched recipes rather than published pinned patched
  images; TeamCity and WebLogic require user-supplied licensed media.
- The 100x/zero-bug proof was rerun after Sprint 13 and is recorded at the
  end of `plan/limits.md` (measured on `a6da411`; 633 passing tests; new
  dependency `ed25519-dalek` adds curve25519/fiat-crypto crates, 300 normal /
  467 lock packages; fresh v4→v11 migration first 175 ms window / 1206 ms
  paint, warm v11 133-153 ms window / 1186-1222 ms paint).
