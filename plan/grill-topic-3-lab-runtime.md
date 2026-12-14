# Grill session — Topic 3: Lab runtime and isolation

Date: 2026-12-14
Participants: owner, agent

## Carried from previous topics

- Lab is a separate, isolated, always-available surface; Safety Mode does not
  gate it.
- Guided and free play are both available.
- Lab packages use `.crucible` and are validated before install.
- Full exploits, arbitrary commands and persistence are allowed inside the
  disposable target; reset/snapshot removes them.
- The attack adapter and normal app are out of scope here.

## Settled

- Runtime order: rootless Podman first for Tier 1/Tier 2. QEMU/libvirt is an
  optional VM tier in M6, user-installed, with user-supplied ISOs and host-only
  networking. Podman is the default for all container labs.
- One internal network per lab instance, created on start and destroyed on
  reset. Targets, attacker and callbacks in the same lab share it intentionally.

- Exploit code always runs in the attacker container, on the lab network; the
  host only orchestrates. No host execution for simple labs.

- Image policy: pinned digests only; no silent pull. The user reviews the digest
  and confirms the pull once per image. Offline bundles remain an option.

- Resource limits: each lab declares a minimum; the runner applies conservative
  defaults (for example 2 CPU, 2–4 GB RAM, 512 MB attacker) and the user can
  raise them up to a global budget (75% of host RAM/CPU) and lower them. Hard
  cap is enforced by the runner; no unlimited lab.

- Reset semantics: container `Reset` destroys and recreates from the image,
  including volumes; `Restart` preserves state. VM `Reset` reverts to the clean
  snapshot; `Stop` preserves state. Replay always uses hard reset.

- Target guard default: reject public IPs, host interfaces, default route, host
  mounts, Docker socket, `--privileged`, `--network host` and unpinned images;
  only the current lab network is accepted.
- Advanced local labs may opt into host access with a global switch and a
  host-integrated label. Imported packages need `requires_advanced` and explicit
  package trust. Advanced labs are never in the default catalog.

## Open

None. Topic 3 is closed.
