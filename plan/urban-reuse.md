# Urban Hack Sentinel reuse decisions

Source: `/tmp/opencode/urban-hack-sentinel`, commit `d3d1db8`. MIT declared, but
the repository has no LICENSE file and its own notes show mixed WPair/Stryker
provenance. Reuse **designs and test patterns**, not the Python execution stack,
API, plugin manager, BLE/HID exploit code or TUI. If code is ever reused, add the
MIT notice and attribution.

## Adopt

1. **Scope guard with one authorize gateway.** Default-deny for lab targets and
   optional project scope; one function checks target + category + Safety Mode.
   It is a technical guard, not a per-device consent prompt.
2. **Capability report with probe evidence.** Capability, supported/reason/
   remediation/detail; no inference from `iw phy` output or import success.
3. **Persisted job model with one terminal event.** `job_id`, monotonic `seq`,
   `started`/`stdout`/`stderr`/`exit`, one terminal state, cancel.
4. **Evidence bundle with canonical hashes.** SHA-256 + BLAKE2b, size, timestamp,
   custody entries, signed manifest.
5. **Retention only for logs and full evidence.** Findings/reports stay until
   delete; logs/full evidence get a TTL.
6. **Tool manifest with integrity.** Exact version, source, package, SHA-256,
   expected binary; Doctor compares.
7. **Executable-only content registry.** No inventory entry without a working
   entrypoint and fixture.
8. **Dry-run that produces a plan.** Shows the exact argv/targets/side effects;
   never returns a fake success.
9. **One-owner radio lock per adapter.** WiFi and BLE operations on the same
   adapter serialize; cancellation releases the lock.
10. **Wardriving/export local-only.** GPS + WiGLE/Kismet/CSV; no upload by
    default.
11. **Fast Pair passive advertisement + model lookup only.** No account key,
    no HFP chain in normal mode; active chain stays in Destructive/Lab.
12. **Teaching result card.** Expected vs observed, evidence hash, remediation,
    confidence, replay link.

## Reject or defer

- chroot/process-hardening stack and `nsexec`/`unshare` code;
- in-process plugin manager and hot reload;
- Metasploit RPC client/console wrapper (use the real `msfconsole`);
- HID/BT HID/ESP32 HCI/account-key persistence;
- `attack-all` fan-out without a strong scope;
- speculative CVE detectors presented as verdicts;
- MQTT/CoAP fuzzing, floods, camera default-credential brute force;
- WiGLE/Hashtopolis upload, LLM exploit chains.

## Positive-control guard tests

Every dangerous action gets a negative test: scope off, missing capability,
wrong adapter, wrong Safety Mode, public target, host mount, unsigned pack,
missing fixture. The test must fail closed and leave no orphan process, monitor
interface or namespace.

## Contracts

- `authorize(target, category, mode) -> Decision`
- `CapabilityReport { capability, supported, reason, remediation, detail }`
- `Job { job_id, seq, state, terminal_event, exit_code }`
- `Evidence { path, sha256, blake2b, size, created_at, custody, signature }`
- `ContentEntry { concept_id, track, tier, prerequisites, entrypoint, fixture }`
- `ResultCard { expected, observed, confidence, evidence_hash, remediation }`

## Sequencing

Adopt the scope guard, job model, capability report and evidence bundle first;
they are prerequisites for the CVE pack, lab and review bundle. Dry-run and the
radio lock land with the first WiFi slice. Wardriving and Fast Pair passive lookup
are post-1.0 unless they are already in the launch lab track.
