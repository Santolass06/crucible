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

## Open

- Q2: How are tools installed and updated (pacman, static, AUR, pipx)?
- Q3: How are tool versions pinned and verified?
- Q4: What is the doctor/health model?
- Q5: What is the uninstall/cleanup model?
- Q6: How are Crucible app updates delivered and verified?
