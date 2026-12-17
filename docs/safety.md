# Safety model

Crucible is for **personal, authorized security testing, education and
research**. Use it only on devices you own or have explicit documented
permission to test. Read [`../TERMS.md`](../TERMS.md); it is accepted once at
first run and stored as `terms_accepted_version`.

## One global Safety Mode

The global **Safety Mode** has three levels and starts at **Safe**:

- **Safe** — read-only probes, baselines and version or firmware evidence.
- **Intrusive (Lab)** — exercises a bug without permanent damage; sessions are
  discarded.
- **Destructive** — availability-impacting demos and reviewed RCE proofs with
  a fixed command.

There is no per-action or per-device consent prompt. The terms acceptance and
the Safety Mode selector are the authorization boundary. Lowering the mode
stops active normal-app work above the new mode (including active WiFi actions,
BLE operations and lab focus cancellations) and the UI keeps a persistent
badge and destructive banner.

## What Safety Mode gates

Safety Mode gates **Crucible-authored CVE pack content** on real devices and
the destructive-only parts of BLE/WhisperPair and HFP. Intrusive and destructive
variants are hidden, not merely disabled, when the mode is too low; the Rust
command re-reads the mode before opening a socket or starting an action.

## What it does not gate

These surfaces are deliberately separate and keep their own rules:

- The disposable local **Lab** with its internal network and reset.
- Raw **msfconsole** and user-installed Metasploit modules.
- External tools run from the Toolbox (Nmap, Nuclei, Hydra, Cameradar,
  SearchSploit, hashcat, aircrack-ng and others).
- The optional local lab VM when provided.

The lab runs full exploits, interactive shells and persistence demos only
against disposable local targets on an internal network; reset removes the
containers, networks, volumes and ports. Nothing persists on the host.

## Content limits and deferred capabilities

Crucible does not ship malware, persistence on real devices or the host,
credential exfiltration, ransomware or autonomous propagation. Its own RCE
proof sends one fixed benign command and stops. Destructive home-audit content
and default-credential attempts remain unshipped pending a separate review.

Metasploit is exposed as a separate standard tool; its modules are not filtered
by the app and remain your responsibility.

## Evidence, redaction and data

- Evidence levels and audit levels are local settings. Secrets are redacted
  before JSONL logs or exports are written; nothing is uploaded.
- Audit logs default to metadata only; full audit and full evidence are
  explicit local `0600` levels with warnings.
- Project reports redact handshake passphrases, SSIDs, BSSIDs and secret argv
  values when redaction is on.
- Settings, data and state live outside the repository under
  `~/.config/crucible`, `~/.local/share/crucible` and
  `~/.local/state/crucible` with private directories and files.
- Search indexes respect the evidence level and never index MAC/OUI/serial
  identifiers or secret arguments.

## WiFi and radio safety

The external adapter is isolated in its own network namespace; the internal
adapter keeps its route and connectivity. Deauth and WPS require Destructive
mode, are bounded and target one BSSID/interface; there is no global process
kill and no broadcast deauth by default. See
[`adapter-isolation.md`](adapter-isolation.md).

## BLE, WhisperPair and HFP privacy

- Scan is explicit and passive by default; GATT explorer is read-only.
- Active KBP probe requires Intrusive or Destructive; the full lab chain
  requires Destructive and one named 10-minute lab target.
- Account and session keys are generated in memory, zeroized and **never**
  persisted, logged, exported or uploaded at any privacy level.
- Privacy level A keeps lab-only HFP with deleted-unless-kept local WAV at
  `0600`; B encrypts kept local recordings with a separate local recording key
  (`.cruhfp`, AES-256-CTR + HMAC-SHA256) and keeps lab-only HFP; C allows an
  explicit normal-device HFP capture in Destructive mode and an optional single
  explicit HTTPS upload to a user-provided endpoint after per-run confirmation.
- Changing privacy level or dropping Safety Mode cancels an active capture.

## Signed updates and data deletion

- Update envelopes (CVE pack updates and the app release manifest) are verified
  with the pinned Ed25519 key before use. CVE pack install requires a preview
  and explicit confirmation of a newer pack; the app release check is read-only
  and never downloads or installs packages. See [`updates.md`](updates.md).
- **Settings → Delete local data** is the explicit “delete everything” action.
  It requires typing `DELETE`, clears all local rows/files/settings, never
  follows symlinks outside app directories and never removes system tools or
  packages. After it completes, the first-run terms gate returns.

## Lab packages and media

- `.crucible` packages are data-only, validated before install, installed
  privately (`0600`) and never executed, uploaded or started automatically.
- Signed packages verify Ed25519 signatures over complete checksums and require
  a pinned signer key or explicit pin; unsigned packages require the global
  policy or one-time trust.
- Proprietary targets such as WebLogic and TeamCity are user-supplied licensed
  media: never redistributed, never pulled, and refused until the licence
  notice hash is acknowledged. Heavy or wrong-architecture labs are hidden by
  capability gates.

## Reporting a problem

Do not open a public issue with exploit details. Follow [`../SECURITY.md`](../SECURITY.md)
for private vulnerability reporting. For the release limitations and residuals,
see [`release-notes.md`](release-notes.md).
