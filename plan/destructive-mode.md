# Safety modes and destructive variants

## Scope

Safety Mode gates the **normal app's Crucible-authored CVE content** against real
devices. It does not gate the lab, the raw `msfconsole`, user-installed MSF
modules, or other external tools.

The lab is a separate, isolated, disposable surface. It is always available and
has its own destructive badges, stop and reset. Safety Mode never hides a lab
and never stops a lab. The UI label is “Safety Mode — normal app”, never “safe
for everything”.

## One global setting

`Settings → Safety` has a three-way selector. It is off by default and is the
only gate beyond accepting `TERMS.md` once.

| Mode | What runs | UI |
|---|---|---|
| `safe` | read-only probes, baselines, version/firmware evidence | normal |
| `intrusive` | exercises the bug without permanent damage: session creation, login bypass, active pairing probe | amber badge `LAB` |
| `destructive` | availability-impacting demos and reviewed RCE proofs with a fixed benign command | red badge `DESTRUCTIVE` and a persistent banner |

`intrusive` does not ask per target. `destructive` does not ask per target
either; the global mode plus the once-only terms acceptance is the boundary.
Switching down to `safe` cancels any running intrusive/destructive job.

## Content schema

Each CVE has variants, each with its own mode:

```json
{
  "id": "CVE-2019-0708",
  "variants": [
    {"id": "posture", "mode": "safe", "entrypoint": "posture.py"},
    {"id": "active-scan", "mode": "destructive", "entrypoint": "active_scan.py",
     "warning": "May BSOD the host. Owned lab machine only."}
  ]
}
```

Rules:

- A `safe` variant always runs.
- An `intrusive` variant runs only in `intrusive` or `destructive` mode.
- A `destructive` variant runs only in `destructive` mode.
- A destructive variant must have a warning and a fixture that proves the
  runtime gate.
- A session/token created by any variant is discarded immediately and never
  stored.
- No variant may persist, exfiltrate credentials, or propagate.

## Variant matrix

| CVE | Safe | Intrusive | Destructive |
|---|---|---|---|
| CVE-2017-0144 EternalBlue | MSF IPC$ scanner | — | — |
| CVE-2024-27198 TeamCity | baseline + bypass GET | — | — |
| CVE-2023-51467 OFBiz | baseline + ping | — | — |
| CVE-2024-1709 ScreenConnect | wizard GET | — | — |
| CVE-2017-7921 Hikvision | deviceInfo only | — | — |
| CVE-2025-2492 ASUS | two-request probe, experimental | — | — |
| CVE-2020-0796 SMBGhost | negotiate + build correlation | — | optional crash demo, public trigger only, no payload |
| CVE-2025-36911 WhisperPair | model + firmware | active KBP probe | account-key write / HFP capture (lab device) |
| CVE-2021-33044/45 Dahua | fingerprint | one login bypass, session discarded | — |
| CVE-2019-0708 BlueKeep | RDP posture | — | MSF `ACTION=Scan` only; never `Crash` |
| CVE-2022-27255 Realtek | management fingerprint | — | existing crash checker, owned router |
| CVE-2026-140097 Vite dev server | version/fingerprint | — | RCE proof with fixed command |
| CVE-2026-109618/109619 PHP2Shell | version/fingerprint | — | lab-only RCE proof if a stable fixed-command trigger exists |
| CVE-2026-114938 Java2Shell | version/fingerprint | — | lab-only RCE proof if a stable fixed-command trigger exists |

## Lowering the mode

Switching down takes effect immediately:

- normal-app jobs above the new mode are cancelled;
- capture/deauth/WPS stop and the attack adapter is restored;
- lab targets are not touched; they are stopped or reset from the Lab page;
- the raw `msfconsole` and user modules are not touched.

No per-job confirmation. A summary shows what was cancelled.

## UI behaviour

The CVE list is filtered by the current mode. An entry with no variant for the
current mode is not rendered at all; it is not shown disabled and it is not
shown with a lock.

| Current mode | Entries visible | Variants visible |
|---|---|---|
| `safe` | only entries with a `safe` variant | `safe` |
| `intrusive` | entries with `safe` or `intrusive` | `safe` + `intrusive` |
| `destructive` | every entry | all variants |

- An entry that only has `intrusive`/`destructive` variants is absent in
  `safe` mode.
- An entry that only has `destructive` variants is absent in `safe` and
  `intrusive` modes.
- No modal appears when running an entry. The mode badge is always visible.
- The audit log records mode switches and every intrusive/destructive run.
- A new `TERMS.md` version requires one re-acceptance; it does not re-prompt per
  run.

## RCE proof contract

An `rce_proof` variant is allowed only in `destructive` mode and only when:

- the proof command is fixed and allowlisted: `id`, `whoami`, `uname -a`, or
  `echo CRUCIBLE_RCE_PROOF`;
- the target response is captured once and the connection is closed;
- there is no interactive shell, no command field, no reverse shell, no file
  upload/download, no persistence, and no credential access;
- the variant declares the exact request and the expected marker;
- a local fixture proves both vulnerable and patched behavior.

If a CVE needs an application-specific gadget or a multi-stage chain, it stays
as detection/fingerprint plus a manual lab recipe. PHP2Shell and Java2Shell are
in that category until a stable fixed-command trigger exists. Interactive
exploitation belongs in the Metasploit console or in local lab targets, not in a
custom CVE command channel.

## Hard boundaries

Even in `destructive` mode the app will not ship persistence, credential
exfiltration, ransomware, autonomous propagation, interactive RCE, or modules
that modify a target's configuration. Destructive demos exercise a documented
bug and stop; they do not leave the target in a changed state.
