# Release notes — v0.1.0

Date: 2026-12-17. First packaged release of Crucible, a native Linux security
workbench for authorized personal testing, learning and small-team education.
Licensed GPL-3.0-only; see [`../LICENSE`](../LICENSE),
[`../ATTRIBUTION.md`](../ATTRIBUTION.md) and
[`../THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md).

## Highlights

- **Toolkit and CVE pack** — native Nmap, Nuclei, SearchSploit/Arsenal, Hydra,
  Cameradar and project evidence reports; twelve curated CVE entries with
  safe, intrusive and destructive variants behind one global Safety Mode;
  Home Network Audit for private `/24` or narrower networks with scope guard,
  ownership attestation, retests, link-loss cancellation and redacted reports.
- **Metasploit** — raw `msfconsole` PTY, curated presets, live module browser,
  `msfvenom` allowlists and verification, sessions, explicit user modules and
  a guided disposable loopback lab profile. Installed separately as an
  optional tool.
- **Lab** — rootless Podman runner with isolated internal networks, loopback
  publishing, cgroup limits, inspect/nft guards, reset/replay and target shell;
  29 embedded labs (concept web, Tier 1/2 CVE content), capability gates for
  RAM/CPU/architecture, user-supplied licensed media acknowledgement, `.crucible`
  signed/unsigned package import/export, authoring and schema v11.
- **WiFi isolation** — external telescope/USB adapter fingerprint selection,
  isolated wiphy namespace sessions, target-only rfkill and regulatory restore,
  bounded capture, injection-gated deauth/WPS, MAC restore, handshakes and
  wordlists, crash recovery, shared-adapter opt-in capability matrix.
- **BLE / WhisperPair / GeoMac** — BlueZ LE scan and advertisement history,
  read-only GATT explorer, embedded 25-model/2,878-row Fast Pair database,
  passive and active verification, loopback simulator modes, single-target
  destructive lab chain with keys never persisted, HFP AG diagnostics and
  bounded capture with privacy levels A/B/C, scoped real BlueZ pairing agent,
  offline GeoMac map with explicit Apple WLoc lookup and masked KML/CSV export.
- **Packaging and release** — Arch package with desktop entry, scalable and
  raster icons, polkit policy, documented optional sudoers and udev examples,
  AppStream metadata, Doctor privilege-setup status with remediation, English
  and European Portuguese shell/Home/Settings/Terms catalogs, install/first-run/
  isolation/CVE authoring/safety docs, and a license audit script.
- **Data** — SQLite schema v11 with migrations preserving earlier projects,
  jobs, audits, handshakes, WiFi, MSF lab, lab, BLE, GeoMac and HFP rows.
  Private `0700`/`0600` directories and files; account and session keys are
  never persisted.

## Install

```sh
git clone https://github.com/Santolass06/crucible.git
cd crucible
scripts/test.sh
scripts/package-arch.sh
sudo pacman -U artifacts/crucible-0.1.0-1-x86_64.pkg.tar.zst
```

See [`install.md`](install.md) for dependencies, polkit/sudo setup, optional
udev rule, verification, uninstall and rollback, and [`first-run.md`](first-run.md)
for the first-run walkthrough.

## Release artifacts

| Artifact | Verification |
|---|---|
| `artifacts/crucible-0.1.0-1-x86_64.pkg.tar.zst` | SHA-256 written next to the package by `scripts/package-arch.sh` and recorded in [`proof/sprint-14-packaging.md`](proof/sprint-14-packaging.md) |
| `src-tauri/target/release/crucible` | release binary built by `npx tauri build --no-bundle` and packaged as `/usr/bin/crucible` |
| `src-tauri/target/release/crucible-helper` | release helper packaged as `/usr/lib/crucible/crucible-helper` (0755 root:root) |

The package is built from the committed source archive by
`scripts/package-arch.sh`; the archive SHA-256 is injected into the PKGBUILD
and recorded next to the package. Sizes, digests, the installed file list and
the clean-install transcript are recorded in
[`proof/sprint-14-packaging.md`](proof/sprint-14-packaging.md).

## Upgrade and data

Install a newer package over the old one with `pacman -U`. Database migrations
preserve existing rows. Uninstalling with `pacman -Rns crucible` removes the
app, helper, desktop entry, icons, policy and packaged docs; user data under
`~/.config/crucible`, `~/.local/share/crucible` and `~/.local/state/crucible`
stays until you delete it explicitly. See [`install.md`](install.md).

## Known limits and residuals

- Physical testing is owner/residual work: no physical HFP headset or
  vulnerable/patched Fast Pair accessory was tested; real SCO/audio capture and
  the live end-to-end pairing/account-key chain remain fixture/simulator proven;
  no live external HTTPS HFP upload endpoint was exercised; Apple WLoc is
  undocumented and the live lookup returned no location for a synthetic BSSID.
- Real RF deauth/WPS against a physical lab AP and physical Shared adapter mode
  were not rerun for this release; the real isolated MT7612U proof and kill -9
  recovery are in [`proof/sprint-07-wifi.md`](proof/sprint-07-wifi.md).
- Metasploit, Hydra, Cameradar, Nuclei, SearchSploit, hashcat and reaver/wash/
  pixiewps are optional external tools and were absent on the reference host
  and CI; their proof is fake-binary, fixture and parser level. Real
  `msfconsole`, `msfvenom`, Hydra and Cameradar execution remains untested on
  this host.
- Six concept web labs are live-proven vulnerable/patched/isolation/reset on
  rootless Podman; Tier 1/2 CVE images beyond PHP2Shell start/cgroup containment,
  the Shellshock digest pull and those concept labs were not all pulled or
  exploited live. WebLogic/SambaCry/Heartbleed have documented patch recipes
  rather than pinned patched images; TeamCity/WebLogic require user-supplied
  licensed media and were not started in proof.
- Destructive home-audit content and default-credential attempts remain
  unshipped pending review.
- The v0.1.0 package predates the post-release update and cleanup work now on
  `main`: signed CVE pack update files (preview, explicit install, restore
  bundled, schema v12), a read-only signed app release check, the explicit
  “Delete local data” flow and the embedded About/licenses documents. See
  [`updates.md`](updates.md). The v0.1.0 package itself does not contain those
  surfaces.
- The UI catalogs cover the shell, navigation, command palette, first-run terms
  gate, Home, Projects, Toolbox and Settings; other module pages remain in
  English in v0.1.0. English is the source language.
- Full mutation testing is documented as a tooling residual in
  [`../plan/limits.md`](../plan/limits.md); Lean models run locally but the CI
  container skips Lean when no toolchain is installed.
- No universal correctness or security multiplier is claimed. The categorical
  invariants, tests, guards and proof records are the guarantee; see
  [`../plan/limits.md`](../plan/limits.md) and
  [`../plan/pitfalls.md`](../plan/pitfalls.md).

## Verification

- `scripts/test.sh` runs guards (with self-tests), ESLint at zero warnings,
  Vitest, Vite build, rustfmt, clippy `-D warnings`, Rust tests and Lean models.
- `python3 scripts/license_audit.py` audits Cargo and frontend runtime licenses,
  content licenses, `LICENSE`, `ATTRIBUTION.md` and `THIRD-PARTY-NOTICES.md`.
- `python3 scripts/package_audit.py` validates the desktop entry, polkit XML,
  AppStream XML, icons, PKGBUILD contents and package metadata.
- Update/data check: `python3 scripts/sign_update.py --self-test`,
  `python3 scripts/update_audit.py --self-test` and
  `python3 scripts/update_audit.py`.
- Proof records: [`proof/sprint-07-wifi.md`](proof/sprint-07-wifi.md),
  [`proof/sprint-08-m4a.md`](proof/sprint-08-m4a.md),
  [`proof/sprint-09-msf.md`](proof/sprint-09-msf.md),
  [`proof/sprint-10-lab.md`](proof/sprint-10-lab.md),
  [`proof/sprint-11-ble-geomac.md`](proof/sprint-11-ble-geomac.md),
  [`proof/sprint-12-ble-hfp.md`](proof/sprint-12-ble-hfp.md),
  [`proof/sprint-13-lab-library.md`](proof/sprint-13-lab-library.md) and
  [`proof/sprint-14-packaging.md`](proof/sprint-14-packaging.md).
