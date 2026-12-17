# Crucible

A native Linux security workbench for authorized personal testing, learning, and
small-team education. Crucible is not a phone app port; it is an independent
desktop product built around four surfaces:

1. **Toolkit, CVE Pack and Home Audit** — real devices, authorized targets,
   safe/intrusive/destructive verification variants gated by a global Safety
   Mode, and a guided private-network inventory with evidence and reports.
2. **Lab** — disposable local targets with full exploit code, interactive
   shells, destructive exercises, guided and free play, review and replay.
3. **Lab authoring and sharing** — create a lab, test it, export a signed
   `.crucible` package, import one from an association or instructor.
4. **Metasploit** — the installed `msfconsole` as a standard tool, with curated
   presets, module browser, `msfvenom`, sessions, and explicit user modules.

Status: **Sprint 13 / M5B complete**. The shell, terminal, Nmap, local network,
Nuclei, Arsenal, twelve-entry CVE pack, Home Network Audit, WiFi isolation,
Hydra, Cameradar, project reports, Metasploit normal/lab profiles, BLE /
WhisperPair and GeoMac, HFP capture/privacy levels and the rootless Podman lab
library (catalog, 29 labs, three live-proven pilots, six live-proven concept
labs, Tier 1/2 CVE content, capability gates, `.crucible` authoring/import/
export with Ed25519 signatures, embedded target shell, reset/replay and
isolation probe) are implemented and gate-green. M6 packaging/release is next.
See [`plan/sprint-13.md`](plan/sprint-13.md),
[`docs/proof/sprint-13-lab-library.md`](docs/proof/sprint-13-lab-library.md),
[`plan/CONTEXT.md`](plan/CONTEXT.md) and [`plan/roadmap.md`](plan/roadmap.md).

## Stack

- Tauri 2
- React 19 + TypeScript + Vite
- Rust backend
- xterm.js
- Native Linux tools (`nmap`, `aircrack-ng`, `hashcat`, `metasploit`, ...)

## Layout

```
src/            React UI
src-tauri/      Rust backend and Tauri commands
src-tauri/src/bin/crucible-helper.rs
                root helper, argv allowlist, no shell
content/        CVE pack, lab packages, Nuclei templates, Arsenal entries
plan/           context, roadmap, architecture, features, rules, pitfalls
research/       upstream analysis and designs
scripts/        bootstrap, test, guards, hardware tests
```

## Build

```sh
npm install
npm run tauri dev
```

Requirements: Arch/Omarchy, Rust, Node, `webkit2gtk-4.1`, plus the tools you
intend to use. `scripts/bootstrap.sh` documents the full set.

## Safety

Crucible is for **personal, authorized security testing, education, and
research only**. Use it on devices you own or have explicit permission to test.
Read [`TERMS.md`](TERMS.md); it is accepted once at first run, not per action.

Safe checks run by default. The global **Safety Mode** adds Lab (intrusive) and
Destructive (availability-impacting) variants for normal-app CVE content. The
local lab is a separate isolated surface where full exploits, shells and
persistence demos are allowed and are removed by reset or snapshot. Crucible
does not ship persistence on real devices or the host, credential exfiltration,
ransomware, or autonomous propagation.

## Contributing

Issues and pull requests are welcome. Read [`CONTRIBUTING.md`](CONTRIBUTING.md)
and use the GitHub templates. Security reports go through [`SECURITY.md`](SECURITY.md),
not a public issue.

## Provenance and license

GPL-3.0. See [`LICENSE`](LICENSE) and [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).
Crucible is an independent derivative of an upstream GPL-3.0 project. The
upstream attribution lives in [`ATTRIBUTION.md`](ATTRIBUTION.md); the upstream
name is used only for provenance and credit.
