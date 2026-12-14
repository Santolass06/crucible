# Grill session — Topic 11: toolchain, privileges and updates

Date: 2026-12-14
Participants: owner, agent

## Carried from previous topics

- Native tools, no chroot/QEMU engine for normal use.
- `crucible-helper` is root-owned and invoked by `pkexec`.
- QEMU/libvirt is optional only for lab VMs.
- No per-device authorization; `TERMS.md` once.
- Evidence/audit levels are configurable.

## Settled

- Privilege model: `crucible-helper` via `pkexec`, argv allowlist, ambient
  capabilities; optional scoped sudoers NOPASSWD rule for the helper only. No
  root daemon.

- Tool install: official repos via explicit `pacman` list; static binaries with
  SHA-256 and pinned version; AUR only after a visible confirmation in a
  terminal; pipx/venv for Python; no silent install.

- Tool versions: `tools.json` manifest with exact version, binary, package,
  source and SHA-256; Doctor compares installed vs expected; unknown/outdated is
  visible; no silent upgrade; static binaries pinned; AUR manual.

- Doctor: reusable health check for tools/versions, adapter capabilities,
  permissions/helper/polkit/sudo, BLE, OpenCL, disk, stale namespaces and config;
  shows remediation, runs on demand, never changes state without an action.

- Uninstall default: app and helper are removed; user data stays. An explicit
  “delete everything” choice can remove projects, evidence, labs, cache, config
  and tool metadata. System tools are removed only if the user marks them.
  Nothing is deleted silently.

- App updates: signed GitHub Releases + Arch package; app checks version,
  shows changelog/checksum/signature; user confirms; `pacman` installs. No
  silent auto-update.

## Open

None. Topic 11 is closed.
- Q3: How are tool versions pinned and verified?
- Q4: What is the doctor/health model?
- Q5: What is the uninstall/cleanup model?
- Q6: How are Crucible app updates delivered and verified?
