# First run

This walkthrough starts from a clean profile with no Crucible settings or data.
It uses only local, authorized checks and does not contact any network device
until you choose one.

For package installation and privilege setup, see [`install.md`](install.md).

## 1. Launch from the application launcher

Start **Crucible** from your desktop launcher or run `crucible` in a terminal.
The window opens with the terms gate on a fresh profile. The global
**Safety Mode** starts at **Safe**.

## 2. Accept the terms once

Read the bundled terms notice and mark the acceptance checkbox, then choose
**Accept and continue**. The accepted `terms_version` is stored with the
settings (`terms_accepted_version`). A later `TERMS.md` version requires one
re-acceptance; there are no per-action or per-device consent prompts after
that.

The notice is accepted once and is the authorization boundary. Use Crucible
only on devices you own or have explicit documented permission to test.

## 3. Choose the interface language

Open **Settings → Language** and select **English** or **Português (Portugal)**.
The choice is persisted in `settings.json` as `language` and applies to the
shell, first-run gate, Home, Projects, Toolbox and Settings immediately. The
technical names of tools, labs, commands and artifacts are not translated.
English remains the source language and the legal notice is maintained in
English.

## 4. Read Doctor

Home opens with the Doctor report:

- **Tools ready** — required and optional native tools detected read-only.
- **Adapters** — internal and external network adapters with bus, driver and
  reported modes.
- **Helper / Polkit policy / Polkit agent / Optional sudo rule** — the
  packaged privilege setup. Missing items show remediation text and link to
  [`install.md`](install.md).
- **Disk free** and **Stale namespace** — local storage headroom and whether a
  previous isolated WiFi namespace needs recovery.

Choose **Run doctor** after installing tools or changing privilege setup.

## 5. Run a local read-only check

- Open **Toolbox → Terminal** for a local PTY shell as your user.
- Open **Toolbox → Nmap** and run the Discovery or Quick profile against
  `127.0.0.1` to verify the runner and output.
- The **CVE pack** starts with safe behavioral checks; intrusive and
  destructive variants are hidden until you raise Safety Mode in Settings or
  the top-bar badge.
- The **Home Audit** is limited to a private `/24` or narrower network with an
  ownership attestation. Start at Safe.

## 6. Optional modules

- **Lab** uses rootless Podman. The catalog hides labs that exceed the host
  memory, CPU or architecture budget. Image pulls require explicit digest
  review; `.crucible` packages are data-only and never start automatically.
- **WiFi** needs the helper and an external adapter for the default isolated
  path. The internal adapter stays untouched unless you explicitly opt into
  Shared adapter mode after a capability probe.
- **BLE / WhisperPair** uses BlueZ on an explicit scan action; account and
  session keys are never persisted, logged, exported or uploaded at any
  privacy level.
- **Metasploit** uses the separately installed `msfconsole` and `msfvenom`,
  when present in `PATH`. It is not gated by Safety Mode.

## 7. Where data lives

| Path | Contents |
|---|---|
| `~/.config/crucible/settings.json` | Safety Mode, language, theme, terms version, BLE privacy level, active project, lab package policy |
| `~/.local/share/crucible/` | SQLite database, evidence, reports, wordlists, captures, labs, lab packages, signing key |
| `~/.local/state/crucible/` | JSONL audit/event logs and job logs |

Directories and sensitive files are private (`0700`/`0600`). Nothing is
uploaded by default. The only outbound actions are explicit tools you run,
an explicit Apple WLoc lookup, and an explicit HFP upload at privacy C with a
user-provided HTTPS endpoint.

## 8. Next steps

- Safety model: [`safety.md`](safety.md).
- WiFi isolation model: [`adapter-isolation.md`](adapter-isolation.md).
- CVE pack authoring: [`cve-pack-authoring.md`](cve-pack-authoring.md).
- Release notes and known limits: [`release-notes.md`](release-notes.md).
