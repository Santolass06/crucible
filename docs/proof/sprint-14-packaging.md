# Sprint 14 proof — M6 packaging and release

Date: 2026-12-17. Code: Sprint 14 commits `5ee8b11` (packaging, localization,
docs and release tooling), `e07d4bd` (desktop window class alignment) and
`e546664` (dynamic i18n catalogs and test patience). Host: Arch/Omarchy x86_64,
rootless Podman, BlueZ, PipeWire and the security tools listed in
`scripts/bootstrap.sh`; headless Sway at 1500x1800 with software rendering for
the real-app proof. No real device, AP, headset or Fast Pair accessory was
contacted.

## Gate and package

- `scripts/test.sh` green: guards self-test and clean guards, license audit
  self-test and clean audit, package audit self-test and clean audit, ESLint
  `--max-warnings 0`, Vitest (30 files, **235 frontend tests**), Vite build
  without warnings (main chunk 482.82 kB / gzip 137.87 kB; dynamic `en` chunk
  26.33 kB and `pt-PT` chunk 29.88 kB), rustfmt, clippy `-D warnings`, Rust
  tests (**407 passed, 13 ignored**) and Lean models. Total **642 passing
  tests**.
- Release package built from the committed tree at `e546664` with
  `scripts/package-arch.sh` (refuses a dirty tree, `git archive`, injected
  archive SHA-256, staged `makepkg`, no sudo) in 6m8.892s:
  - `artifacts/crucible-0.1.0-1-x86_64.pkg.tar.zst` — 6,889,748 bytes,
    SHA-256 `211f23f9b5ad5aee267e2850324aada850adab42edc7155142d356a8fc532e46`;
  - packaged `/usr/bin/crucible` — 13,237,472 bytes, SHA-256
    `16c2769b52a3661c63e781e73ea07c704e7690d2df58cc2fc29c62f2c5a7fea0`;
  - packaged `/usr/lib/crucible/crucible-helper` — 2,406,752 bytes, SHA-256
    `1f674f8827ae3224cf59cf7ae213b0aa2189df46c82076b2e4ae6f9e80d5374f`.
  - 60 tar entries; 25 installed files under `/usr`: binary, helper (0755
    root:root in the package tar), desktop entry, AppStream metadata, polkit
    policy, optional sudoers and udev examples under `/usr/share/crucible/`,
    seven icons (32–512 px PNG and SVG), license, terms, attribution, notices,
    README and six docs.
  - `python3 scripts/package_audit.py --package artifacts/crucible-0.1.0-1-x86_64.pkg.tar.zst`
    passed: `.PKGINFO`, file list, helper/binary mode 0755 and root:root,
    desktop entry (`desktop-file-validate` clean), polkit XML defaults/path/pt
    description, AppStream metadata/version, sudoers scope, udev scope, PNG
    dimensions, version consistency across Cargo/package/tauri/PKGBUILD.
- CI: run **50142695202** is green in **4m30s** on proof commit `b73e299`.
- License audit: **461 permissive Cargo packages**, **5 weak-copyleft MPL-2.0
  crates** (`cssparser`, `cssparser-macros`, `dtoa-short`, `option-ext`,
  `selectors`; attributed in `THIRD-PARTY-NOTICES.md`), 5 frontend runtime
  packages, content licenses (`GPL-3.0-or-later` CVE pack, `CC-BY-4.0` Fast
  Pair models), `LICENSE`, `ATTRIBUTION.md` (StrykerOSS, upstream commit
  `7590566`, GPL-3.0) and notices checks; self-test covers SPDX `OR`/`AND`,
  parentheses, `WITH LLVM-exception`, weak/forbidden/missing expressions.

## Clean-install and first-run proof

Because the reference user has no passwordless sudo and the host has no
polkit authentication agent running, the package was installed through a real
`pacman -U` transaction into a clean root filesystem on the reference host and
launched in a bubblewrap mount/user namespace that maps the build user to root
and overlays the installed paths. The package tar itself was verified
root-owned by `package_audit --package`; the full system-wide install and
interactive polkit authorization remain owner steps.

1. Fresh rootfs `/tmp/opencode/proof-s14/rootfs-final2` with a copied pacman
   local database; installed with
   `fakeroot pacman -U --noconfirm --disable-sandbox --overwrite /usr/lib/crucible/crucible-helper --dbpath ... --cachedir ... --root ... artifacts/crucible-0.1.0-1-x86_64.pkg.tar.zst`.
   Exit 0; `pacman -Q` returned `crucible 0.1.0-1`; 25 files listed in
   `/tmp/opencode/proof-s14/installed-files-final.log`; install transcript in
   `/tmp/opencode/proof-s14/clean-install-final.log`.
2. Launched from the installed desktop entry with
   `gtk-launch com.santolass.crucible` under headless Sway. Sway reported a
   window titled `Crucible` with `app_id=crucible` (matching the packaged
   `StartupWMClass=crucible`). The fresh profile showed the first-run terms
   gate; no settings file existed before launch.
3. First-run flow driven through the real window with OCR/click coordinates:
   accepted the terms checkbox and **Accept and continue**. Settings persisted
   `terms_accepted_version: "2026-12-14"`, `language: "en"`,
   `safety_mode: "safe"` in the private config directory; Home rendered.
4. Doctor on Home showed **Helper Ready**, **Polkit policy Installed**,
   **Polkit agent Not running**, **Optional sudo rule Not verifiable as user**
   (because `/etc/sudoers.d` is not readable by the user), disk free and no
   stale namespace, and the remediation panel with the hyprpolkitagent and
   optional helper-only sudoers instructions plus `docs/install.md`.
   `cargo test --lib` covers the policy/agent/sudoers detection functions.
5. Settings → Language selected **Português (Portugal)**. The persisted
   settings changed to `"language": "pt-PT"`; the shell, Home and Settings
   rendered in pt-PT with the dynamic `pt-PT` catalog chunk loaded. The
   `pt-PT` language notice and dates were localized.
6. Screenshots captured from the final package:
   - `docs/screenshots/m6-first-run.png` — clean first-run terms gate;
   - `docs/screenshots/m6-home-doctor.png` — Home after acceptance;
   - `docs/screenshots/m6-doctor-setup.png` — Doctor setup facts and
     remediation (Helper Ready, Polkit policy Installed, agent not running);
   - `docs/screenshots/m6-settings-language.png` — Settings in pt-PT with the
     language selector;
   - `docs/screenshots/m6-home-pt-PT.png` — localized Home.
   OCR checks found no personal identifiers or home paths in the screenshots.

## Clean-checkout gate proof

A fresh `git clone` of commit `e546664` was created at
`artifacts/clean-checkout` with no `node_modules` or build artifacts, then
`npm ci` and `scripts/test.sh` were run. The first attempt exposed two
defects: two jsdom tests timed out at the default 5 s under cold parallel
compilation, and the main Vite chunk crossed 500 kB after adding both i18n
catalogs. Both were fixed in `e546664`: `vitest.config.ts` has one shared
30 s `testTimeout`/`hookTimeout`; `src/i18n` loads both catalogs via dynamic
imports with a tiny boot fallback; `scripts/test.sh` fails on Vite `(!)`
warnings; `check_test_patience` guards both. The repeat clean-checkout run
result is recorded below.

```text
e546664
guards self-test: ok
guards: ok
license audit self-test: ok
license audit: 461 permissive cargo packages, 5 weak-copyleft, 5 frontend runtime packages, content licenses checked
license audit: ok
package audit self-test: ok
package audit: ok (crucible 0.1.0, desktop/policy/metainfo/icons/docs/PKGBUILD)
package audit: ok
frontend: ok
rust: ok
models: ok
all checks passed
real 5m17.295s
exit 0
```

## Automated proof summary

- `language_parses_contract_values_and_old_settings_default_to_english`:
  `en`/`pt-PT` parse/serialize, old settings without `language` default to
  English, persisted settings include `language`.
- `notes_explain_missing_polkit_agent_policy_and_optional_sudoers_rule`,
  `sudoers_rule_requires_nopasswd_on_the_exact_helper_path`,
  `polkit_agent_detection_matches_known_agent_processes`: Doctor setup state
  and remediation.
- `src/i18n/catalog.test.ts`: en/pt-PT key sets identical, interpolation
  placeholders identical, non-empty values, sample translations, parameter
  interpolation and unknown placeholders, language list; `SettingsPage.test`
  renders the language selector and pt-PT Settings including the never-persist
  BLE note; `src/test/setup.ts` loads both catalogs before page tests.
- `scripts/package_audit.py --self-test`: rejects broad sudoers/udev/desktop
  entries and bad icon sizes.
- `scripts/license_audit.py --self-test`: SPDX expression classification.
- Guards: `check_packaging` and `check_i18n_wiring` with self-tests; updated
  HFP/lab-package guards read localized catalogs; markdown link check covers
  `docs/`.

## Defects caught and fixed in Sprint 14 (5)

1. `makepkg` applied system `-flto=auto`/debug options against the Rust build
   with bundled SQLite, causing undefined `sqlite3_*` symbols at final link;
   fixed with `options=(!lto !debug)` in the PKGBUILD and required by
   `package_audit.py`/`check_packaging`.
2. `scripts/package-arch.sh` wrote packages under the Vite `dist/` directory;
   `npm run build` failed with EACCES/emptyDir on the proof rootfs; moved to
   `artifacts/`, added `.gitignore` entry and guard against `dist/` in the
   packaging script.
3. The desktop entry used `StartupWMClass=com.santolass.crucible` while the
   real window reported `app_id=crucible` under Sway; aligned to `crucible` and
   updated package audit/guard.
4. Clean-checkout gate: two jsdom tests exceeded Vitest's default 5 s timeout
   during cold parallel compilation; added shared 30 s timeouts and the
   `check_test_patience` guard.
5. Clean-checkout gate: main Vite chunk reached 538.40 kB after importing both
   i18n catalogs, emitting the >500 kB warning; switched to dynamic catalog
   chunks (main 482.82 kB) and made `test.sh` fail on Vite warnings.

## Residuals and limits

- Host-wide `sudo pacman -U` install, interactive polkit authorization through
  a running agent, and actually installing the optional sudoers/udev examples
  were not performed because the reference user has no passwordless sudo and
  no polkit agent is running; the documented commands and Doctor status logic
  are tested, and the clean rootfs/sandbox proof covers installation,
  launcher, first-run, Doctor and language persistence.
- The optional sudoers example grants `NOPASSWD` to `%wheel` for the exact
  helper path only; narrow it to your user/group if desired. The package never
  installs it or the optional udev rule into active directories.
- UI catalogs cover the shell, navigation, command palette, first-run terms
  gate, Home, Projects, Toolbox and Settings; other module pages (Lab, WiFi,
  BLE, GeoMac, CVE, Home Audit, Metasploit, Hydra, Cameradar, Reports, Nmap,
  Nuclei, terminal) remain English in v0.1.0. The legal `TERMS.md` notice is
  English with a localized note.
- Signed CVE pack updates, in-app update checks and a delete-everything UI
  remain planned; no updater or silent install was added.
- Sprint 13 hardware/tool residuals remain (physical HFP/WhisperPair/WLoc,
  absent real Metasploit/Hydra/Cameradar/Nuclei/SearchSploit/hashcat binaries,
  Tier 2 image pulls, destructive home-audit/default-credential content,
  physical RF/WPS and shared-adapter reruns). The 100x/zero-bug proof was
  rerun after Sprint 14 and is recorded at the end of `plan/limits.md`
  (measured on `08dab92`; 642 passing tests; 300 normal / 467 lock Rust
  packages; warm schema v11 startup 139-155 ms window / 1269-1283 ms paint;
  fresh v4-to-v11 first migration 164 ms / 1319 ms). CI run 50152368853 is
  green in 6m0s on proof commit `462a4f2`.

## Reproduce

```sh
scripts/test.sh
python3 scripts/license_audit.py --self-test
python3 scripts/license_audit.py
python3 scripts/package_audit.py --self-test
python3 scripts/package_audit.py
scripts/package-arch.sh
python3 scripts/package_audit.py --package artifacts/crucible-0.1.0-1-x86_64.pkg.tar.zst
sha256sum artifacts/crucible-0.1.0-1-x86_64.pkg.tar.zst
mkdir -p /tmp/opencode/proof-s14/rootfs-final2/var/lib/pacman
cp -a /var/lib/pacman/local /tmp/opencode/proof-s14/rootfs-final2/var/lib/pacman/local
fakeroot pacman -U --noconfirm --disable-sandbox --overwrite /usr/lib/crucible/crucible-helper \
  --dbpath /tmp/opencode/proof-s14/rootfs-final2/var/lib/pacman \
  --cachedir /tmp/opencode/proof-s14/rootfs-final2/var/cache/pacman/pkg \
  --root /tmp/opencode/proof-s14/rootfs-final2 \
  artifacts/crucible-0.1.0-1-x86_64.pkg.tar.zst
rm -rf artifacts/clean-checkout
git clone . artifacts/clean-checkout
cd artifacts/clean-checkout && npm ci && scripts/test.sh
```
