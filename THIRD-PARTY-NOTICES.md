# Third-Party Notices

Crucible is licensed under the **GNU General Public License v3.0** (see
[`LICENSE`](LICENSE)). This file lists the third-party components the repository
links, bundles or derives content from. Each component keeps its own license.
The upstream GPL-3.0 provenance is in [`ATTRIBUTION.md`](ATTRIBUTION.md).

## Rust crates

These crates are linked into the desktop binary. License texts are available in
the Cargo registry and from each upstream project.

| Crate | License | Use |
|---|---|---|
| `tauri` | MIT OR Apache-2.0 | Desktop shell and IPC |
| `serde`, `serde_json` | MIT OR Apache-2.0 | Serialization |
| `tokio` | MIT | Async runtime |
| `which` | MIT | Tool discovery |
| `nix` | MIT | Unix process and signal handling |
| `rusqlite` | MIT | SQLite bindings |
| `portable-pty` | MIT | PTY terminal |
| `base64` | MIT OR Apache-2.0 | Fixture and protocol encoding |
| `roxmltree` | MIT | Nmap XML parsing |
| `sha2` | MIT OR Apache-2.0 | Evidence and pack digests |
| `bluer` | MIT OR Apache-2.0 | BlueZ D-Bus LE scan, GATT, notifications |
| `p256` | Apache-2.0 OR MIT | Fast Pair P-256 ECDH |
| `aes` | MIT OR Apache-2.0 | Fast Pair AES-128-ECB blocks |
| `zeroize` | Apache-2.0 OR MIT | Wiping session and account keys from memory |
| `async-trait` | MIT OR Apache-2.0 | Async GATT and WLoc transport traits |
| `futures-util` | MIT OR Apache-2.0 | BlueZ event/notification streams |
| `rand_core` | MIT OR Apache-2.0 | OS randomness for salts and keys |
| `ed25519-dalek`, `curve25519-dalek`, `ed25519` | BSD-3-Clause / Apache-2.0 | Ed25519 signing and verification of `.crucible` lab packages |
| `zip` | MIT | User module and `.crucible` package archives |
| `tauri-build` | MIT OR Apache-2.0 | Build-time Tauri code generation |

`rusqlite` uses the bundled SQLite amalgamation, which is in the **public
domain**.

### Weak-copyleft crates (MPL-2.0)

These transitive crates are licensed under MPL-2.0 and remain available from
crates.io with their sources. They are linked unmodified and are listed here
for attribution: `cssparser`, `cssparser-macros`, `dtoa-short`, `option-ext`
and `selectors`.

## Frontend packages

These packages are bundled into the built frontend.

| Package | License | Use |
|---|---|---|
| `react`, `react-dom` | MIT | UI |
| `@tauri-apps/api` | MIT OR Apache-2.0 | IPC client |
| `@xterm/xterm`, `@xterm/addon-fit` | MIT | Terminal |
| `vite`, `typescript`, `eslint`, `vitest` | MIT / Apache-2.0 | Build and test only |

## System libraries

Crucible uses the distribution's WebKitGTK, GTK, GLib, libsoup and SQLite. They
are not redistributed by this repository; their licenses and source packages
come from the Linux distribution. The external tools Crucible invokes (`nmap`,
`nuclei`, `searchsploit`, `msfconsole`, `hashcat`, etc.) are installed by the
user and remain under their own upstream licenses.

## Attribution and content licenses

The upstream GPL-3.0 attribution is recorded in [`ATTRIBUTION.md`](ATTRIBUTION.md).
Content and data sources:



| Source | License | Use |
|---|---|---|
| NVD CVE records | Public domain | CVE metadata and CVSS |
| CISA Known Exploited Vulnerabilities | Public domain | KEV status and dates |
| Vendor security advisories | Vendor terms | Linked facts and remediation; no advisory text is copied |
| [ProjectDiscovery nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) | MIT | Probe paths and matcher behavior were cross-checked; no template files are vendored |
| [Hikvision ICSA-17-124-01](https://www.cisa.gov/news-events/icsa-17-124-01) | Public advisory | Affected firmware and remediation |
| [KU Leuven COSIC WhisperPair](https://github.com/KULeuven-COSIC/WhisperPair) | CC BY 4.0 | Fast Pair model metadata, 25 anti-spoofing public keys (`device-info.json`, images stripped) and the 2,878-row `model_ids.csv` catalog bundled under `content/ble/` |
| [Natural Earth](https://www.naturalearthdata.com/) | Public domain | Simplified 110m land geometry rendered as the bundled offline GeoMac SVG world outline |

CVE entries in `content/cve-pack/` are Crucible-authored declarative metadata and
probe specifications. They contain no exploit code, no copied template files and
no vendor binaries. Every entry links its public sources.

Lab entries in `content/lab/` are Crucible-authored manifests, original target
code, walkthroughs, patches, detection notes and original reimplemented exploit
scripts with target guards. Upstream product images are referenced only by
pinned digest for local pulling when their licenses allow it; proprietary
images (for example WebLogic and TeamCity) are user-supplied licensed media and
are never redistributed or pulled by Crucible. No unlicensed PoC code or SEED
lab content is bundled.

## Screenshots

Screenshots in `docs/screenshots/` are captured from the local build. They use
loopback or synthetic fixtures and contain no household device data.
