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

- Gate and package verification: filled in `docs/proof/sprint-14-packaging.md`
  and updated here after the proof run. Build the package from the committed
  tree with `scripts/package-arch.sh`, inspect it with
  `python3 scripts/package_audit.py --package ...`, install it cleanly, launch
  from the desktop entry via `gtk-launch`, accept the terms, run Doctor, switch
  language to pt-PT, verify screenshots and clean state, and run
  `scripts/test.sh` from a clean checkout.
