# Context

## Where we are

Date: 2026-12-14. The repository is public at `Santolass06/crucible`. The
detailed plan is closed (Topics 0–12). M0, M1, M2A, M2B and the M2.5 Home
Network Audit thin slice are implemented and gate-green: shell, settings, Safety
Mode, tool registry, Doctor, adapters, runner, helper self-check, PTY terminal,
Nmap jobs/export, SQLite projects/jobs/search, LAN discovery, Nuclei parser,
SearchSploit/Arsenal, the embedded CVE pack with eight behavioral HTTP checks,
mode filtering, a backend Safety Mode gate, redacted evidence and local history,
and the Safe home audit with scope guard, attestation, deduped inventory,
HTTP/RTSP/UPnP fingerprints, findings and redacted Markdown/JSON reports. The
gate is 196 Rust and 133 frontend tests; the M2.5 proof is in `plan/sprint-05.md`
with screenshots `docs/screenshots/m2.5-audit.png` and
`docs/screenshots/m2.5-audit-scope.png` and report
`docs/proof/m2.5-audit-report.md`. CI run 49343671569 is green on `a9ce011`.
The current 100x/zero-bug impossibility proof for product, Doctor and tests is
at the end of `plan/limits.md` (after M2.5). Mutation tooling remains a
follow-up: Tauri scratch builds make mutants unviable.
Downloaded CVE packs, signature/update verification and HTTPS/SMB/RDP/ONVIF
probes are not implemented. Intrusive/destructive home-audit content, mDNS/TLS/
ONVIF/SMB fingerprints, audit search indexing and retest lineage remain.

## What this is

Crucible is an independent native Linux security workbench for authorized
personal testing, learning, and small-team education. It began as a study of
the GPL-3.0 upstream Android app, but it is no longer a port: the execution
engine, UI, lab, content model, and product intent are its own. Upstream
provenance lives only in `ATTRIBUTION.md` and `THIRD-PARTY-NOTICES.md`.

The product has four surfaces:

- a normal toolkit and CVE pack for real, authorized devices;
- a disposable local lab with full exploits, guided/free play, review/replay;
- lab authoring and signed `.crucible` package sharing;
- Metasploit as a standard external tool, with presets and user modules.

It keeps the network-isolation model, BLE/WhisperPair, and native x86_64 tools.
It adds a global Safety Mode for normal-app CVE content, a Linux toolchain
manager and diagnostics, and no VNC.

## Decisions

1. Stack: Tauri 2, React 19 + TypeScript, Rust backend. See
   `plan/decisions.md` ADR-001.
2. Native execution. No chroot, no QEMU/UML as the tool engine, no Android
   runtime. QEMU/libvirt is optional only for local lab targets. See ADR-002.
3. External WiFi adapter is the attack radio. The internal adapter is never put
   into monitor mode, injection, deauth, or WPS. Attack traffic runs in a
   dedicated network namespace. See ADR-003.
4. BLE / WhisperPair is in scope. Verification is the default; the full chain,
   account-key writes, and HFP capture unlock with the global Destructive/Lab
   Mode. Account keys are never stored or exfiltrated. See ADR-004.
5. CVE content is safe by default and destructive by global toggle. Intrusive
   checks do not ask per target. No malware: no persistence, credential
   exfiltration, ransomware, or autonomous propagation. See ADR-005, ADR-010,
   ADR-011.
6. VNC is out. The host already has a desktop. See ADR-006.
7. Metasploit is exposed as a standard tool: normal use has the raw
   `msfconsole`, presets, `msfvenom` and sessions; the lab profile adds guided
   exercises, disposable targets and walkthroughs. Crucible does not implement
   its own RCE console. See ADR-014.
8. Completed lab sessions are reviewable and replayable. See ADR-015.
9. Privileged execution goes through `crucible-helper`, a root-owned binary
   invoked by `pkexec`; it validates an argv array and runs tools as the invoking
   UID with ambient capabilities. The owner authorized passwordless sudo. See
   ADR-007.
10. React product code bans `useEffect`; one exception file is allowed and named
    in `plan/pitfalls.md`. See ADR-008.
11. English for code, UI, docs, commits, and CVE content; Portuguese only in
    chat. See ADR-009.
12. The port is GPL-3.0, credits upstream, and keeps a provenance commit.
13. A local lab with disposable targets, full exploits and review/replay is in
    scope. See ADR-013.

## Environment (reference host)

- Omarchy / Arch Linux, x86_64 laptop; exact inventory kept private outside the repo.
- Internal WiFi: RTL8852BE (`rtw89`), monitor mode supported; injection not
  guaranteed.
- External WiFi adapter: MT7612U class (`mt76x2u`); modes include managed, AP,
  monitor, IBSS, mesh and P2P. Injection capability is probed, not assumed.
- Internal WiFi: RTL8852BE class (`rtw89`); monitor and AP modes. Shared adapter
  mode requires an explicit opt-in + probe.
- Bluetooth adapter present; `/sys/class/udc` absent, so USB gadget/HID is out.
- `pkexec` available; `hyprpolkitagent` to be installed.
- Tools already present: `nmap`, `aircrack-ng`, `bettercap`. Missing but
  packaged: `hydra`, `hashcat`, `metasploit`, `exploitdb`, `reaver`,
  `macchanger`. `nuclei` and `cameradar` are static amd64 downloads.

## Research inputs

- `research/upstream/cve-candidates.md` — CVE shortlist and pack format (recent/prevalence
  wave being revised).
- `research/upstream/feature-expansion.md` — implemented features, gaps, expansions.
- `research/upstream/whisperpair.md` — protocol and BlueZ port design; the Android engine
  is not a valid CVE test.
- `research/upstream/network-isolation.md` — wiphy move, target-only rfkill, regulatory
  watchdog, recovery.
- `research/upstream/seed-labs-analysis.md` — SEED license (CC BY-NC-SA,
  incompatible), gaps, 28-lab taxonomy and gate-first pipeline.
- `research/upstream/lab-cves.md` — 8 Tier 1, 12 Tier 2, 43 Tier 3/elective labs,
  containment and licensing.
- `plan/cve-selection.md` — installed-base-over-recency policy.
- `research/urban-hack-sentinel-analysis.md` — reuse/reject audit and contracts.
- `research/learning-platforms-analysis.md` — 10 learning ideas, 5 to avoid,
  learning loop and teacher workflow.
- `research/ui-ux-patterns.md` — 15 patterns, 10 anti-patterns, IA, keyboard,
  WCAG and M0/M1 slice.
- `research/visual-design-inspiration.md` — Graphite Ledger direction, tokens,
  layout grammar and brand system.
- `plan/lab.md` — local disposable lab, full exploits, reset, isolation.

## Open questions

- Probe the external MT7612U injection and band/channel matrix; the internal
  RTL8852BE injection remains unknown and must be reported, not assumed.
- BLE lab devices available for WhisperPair testing.
- Whether to publish the package in `omacom/omarchy-pkgs` later.
- Which destructive variants ship in the first pack (BlueKeep active scan,
  CVE-2022-27255 crash probe, SMBGhost crash probe), and their exact warnings.
- M0 implementation is complete; helper installation and polkit wiring are
  still open.
- Content is safe-only in M2B and the M2.5 thin slice. Intrusive/destructive
  entries need reviewed fixtures and warnings before shipping; the engine and
  UI already support the modes.
- The next product milestone is the full M2.5: ONVIF/RTSP/SMB fingerprints,
  8–12 home entries, intrusive variants, retest, the Lean guard model and the
  link-loss integration test. M3 WiFi isolation follows.
