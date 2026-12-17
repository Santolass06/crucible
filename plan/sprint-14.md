# Sprint 14 — M6 packaging, localization and release

Status: implemented, gate-green (proof in `docs/proof/sprint-14-packaging.md`)
Mode: gate-driven; backend, packaging, guards and proof first, UI last

## Goal

Ship v0.1.0 as an installable Arch release: a packaged desktop binary and
root-owned helper with polkit policy, desktop entry, icons, optional
helper-only sudoers and udev examples, persisted English and European
Portuguese catalogs for the core shell, Doctor privilege-setup status with
remediation, install/first-run/isolation/CVE-authoring/safety docs, an
automated license audit and release notes, proven by a clean package build and
a clean-install first-run launch from the app launcher.

## Scope

- Packaging (`packaging/`, `scripts/package-arch.sh`,
  `scripts/package_audit.py`):
  - `packaging/arch/PKGBUILD` builds the release binary from a committed
    source archive with `npm ci` and `npx tauri build --no-bundle`; installs
    `/usr/bin/crucible`, `/usr/lib/crucible/crucible-helper` (0755 root:root),
    desktop entry, hicolor icons (32–512 px and SVG), AppStream metadata,
    polkit policy, optional sudoers and udev examples under
    `/usr/share/crucible/`, license, attribution, notices, terms and docs.
  - `options=(!lto !debug)` avoids makepkg's system LTO flags against the
    bundled SQLite C archive and avoids a separate debug package.
  - `scripts/package-arch.sh` refuses a dirty tree unless `--allow-dirty`,
    archives tracked source with `git archive` (or working tree files with
    `--allow-dirty`), injects the archive SHA-256 into a staged PKGBUILD, runs
    `makepkg`, copies the package to `artifacts/` and writes its SHA-256.
    It never calls `sudo`.
  - `scripts/package_audit.py` checks version consistency, PKGBUILD contents,
    desktop entry (and `desktop-file-validate` when present), polkit XML
    defaults/path/translations, AppStream XML, sudoers scope, udev scope, icon
    PNG dimensions, required docs, release notes and built package metadata
    (`.PKGINFO`, file list, modes, root ownership).
  - Optional files: `packaging/polkit/com.santolass.crucible.helper.policy`
    (`allow_any=no`, `allow_inactive=no`, `allow_active=auth_admin_keep`,
    `exec.path=/usr/lib/crucible/crucible-helper`, English and Portuguese
    descriptions), `packaging/sudoers/crucible-helper.example`
    (`%wheel ALL=(root) NOPASSWD: /usr/lib/crucible/crucible-helper`, never
    installed by PKGBUILD), `packaging/udev/70-crucible-rfkill-uaccess.rules`
    (never installed into an active udev directory), desktop entry with
    `Exec=crucible`, `Icon=crucible`, `System;Security` categories and pt_PT
    locales, AppStream metadata.
- Backend:
  - `settings.rs`: `Language` enum (`en`, `pt-PT`, default `en`), persisted
    `language` field with serde default so old settings files still parse, and
    `set_language` command registered in `lib.rs`.
  - `doctor.rs`: `SetupStatus { polkit_policy, polkit_agent, sudo_rule }` in
    `DoctorReport` with policy file ownership/mode check, `/proc` polkit-agent
    detection, readable sudoers rule check (`None` when unreadable by the
    user), and human remediation notes for missing setup.
- Frontend:
  - `src/i18n/en.ts`, `src/i18n/pt-PT.ts`, `src/i18n/index.tsx`: typed
    catalogs with identical key/placeholder sets, interpolation, provider and
    translator; localStorage-independent language comes from persisted
    settings; `<html lang>` updates with the language.
  - Localized shell, navigation, command palette, first-run terms gate, Home,
    Projects, Toolbox and Settings, including safety labels/descriptions and
    BLE privacy labels. Other module pages remain English in v0.1.0.
  - Settings language selector saved through `set_language`, Settings
    packaging/privilege setup section, Home Doctor setup facts and remediation
    panel.
- Docs and audit:
  - `docs/install.md`, `docs/first-run.md`, `docs/adapter-isolation.md`,
    `docs/cve-pack-authoring.md`, `docs/safety.md`, `docs/release-notes.md`.
  - `scripts/license_audit.py`: Cargo metadata SPDX expression classifier
    (permissive/weak/forbidden, parentheses and WITH exception), direct cargo
    dependencies and weak-copyleft crates in notices, frontend runtime
    licenses, `LICENSE`/`ATTRIBUTION.md`/`THIRD-PARTY-NOTICES.md` tokens and
    content licenses; notices updated with `zip`, `tauri-build`, MPL-2.0
    crate attribution and upstream attribution.
  - Guards: markdown links cover `docs/`; new `check_packaging` and
    `check_i18n_wiring` with self-tests; updated HFP/lab-package copy checks to
    read the catalogs; `scripts/test.sh` runs license and package audits with
    self-tests.

## Non-goals

- Signed CVE pack updates, in-app update/check UI and a delete-everything
  cleanup UI remain planned.
- Full translation of every module page; v0.1.0 covers the shell, navigation,
  command palette, first-run gate, Home, Projects, Toolbox and Settings.
- Shipping the optional sudoers or udev rules by default; both remain
  documented examples.
- Installing system tools or changing firmware/drivers.

## Contracts

- Package installs the helper root-owned mode 0755; the optional sudoers rule
  is never in `/etc/sudoers.d` from the package and allows only the exact
  helper path with NOPASSWD; the optional udev rule is never installed into an
  active directory and only grants `uaccess` for `rfkill`.
- `scripts/package-arch.sh` never calls `sudo`; the PKGBUILD uses a source
  archive hash injected by the script and disables makepkg LTO/debug options
  for the Rust build.
- Language persists in settings, old settings without `language` default to
  English, `set_language` accepts only `en` and `pt-PT`, and en/pt-PT catalogs
  keep identical keys and placeholders.
- Doctor never changes state; setup status is read-only, sudo rule status is
  `null` when unreadable, and notes give remediation without storing secrets.

## Proof

- Gate: `scripts/test.sh` green with guards/self-tests, license audit
  (`461 permissive / 5 weak-copyleft Cargo packages`, 5 frontend runtime
  packages), package audit, ESLint `--max-warnings 0`, Vitest
  (30 files / 235 frontend tests), warning-free Vite build (main 482.82 kB;
  dynamic en 26.33 kB and pt-PT 29.88 kB chunks), rustfmt,
  clippy `-D warnings`, Rust tests (407 passed, 13 ignored) and Lean models =
  **642 passing tests**.
- Package: `scripts/package-arch.sh` built from clean committed tree
  `e546664` in 6m8.892s:
  `artifacts/crucible-0.1.0-1-x86_64.pkg.tar.zst` 6,889,748 bytes SHA-256
  `211f23f9b5ad5aee267e2850324aada850adab42edc7155142d356a8fc532e46`;
  binary 13,237,472 bytes SHA-256
  `16c2769b52a3661c63e781e73ea07c704e7690d2df58cc2fc29c62f2c5a7fea0`;
  helper 2,406,752 bytes SHA-256
  `1f674f8827ae3224cf59cf7ae213b0aa2189df46c82076b2e4ae6f9e80d5374f`;
  60 tar entries / 25 installed files; `package_audit --package` passed.
- Clean install/first run: `fakeroot pacman -U` into fresh rootfs (exit 0,
  `crucible 0.1.0-1`, 25 files), launched via `gtk-launch
  com.santolass.crucible` under headless Sway (`app_id=crucible`); terms
  accepted and persisted, Home rendered, Doctor showed Helper Ready / Polkit
  policy Installed / Polkit agent Not running / Optional sudo rule Not
  verifiable as user with remediation, Settings switched to pt-PT persisted
  `language: pt-PT`; screenshots `m6-first-run.png`, `m6-home-doctor.png`,
  `m6-doctor-setup.png`, `m6-settings-language.png`, `m6-home-pt-PT.png`.
  Host-wide install and interactive polkit auth remain owner steps (no
  passwordless sudo/agent).
- Clean checkout: fresh clone of `e546664` + `npm ci` + `scripts/test.sh`
  (result in `docs/proof/sprint-14-packaging.md`; first attempt exposed and
  fixed the 5 s jsdom timeout and 500 kB chunk warning defects).
- CI: run 50142695202 green in 4m30s on proof commit `b73e299`.
- The 100x/zero-bug proof was rerun after Sprint 14 and is recorded at the
  end of `plan/limits.md` (measured on `08dab92`; 642 passing tests = 407
  Rust + 235 frontend; 300 normal / 467 lock Rust packages; fresh v4-to-v11
  first migration 164 ms window / 1319 ms paint, warm schema v11 139-155 ms
  window / 1269-1283 ms paint; gate 18,980-28,296 ms across five runs; CI
  run 50152368853 green in 6m0s on proof commit `462a4f2`).
- Defects caught/fixed: 5 (makepkg LTO/debug against bundled SQLite;
  package artifacts in Vite `dist/`; desktop `StartupWMClass` vs actual
  `app_id`; jsdom 5 s timeout under cold parallel build; main chunk 500 kB
  warning from both catalogs). Proof/residuals:
  `docs/proof/sprint-14-packaging.md`.
