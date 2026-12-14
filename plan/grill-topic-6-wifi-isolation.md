# Grill session — Topic 6: WiFi isolation

Date: 2026-12-14
Participants: owner, agent

## Carried from previous topics

- Normal app and lab are separate.
- Safety Mode applies to normal-app CVE content.
- The attack adapter is a USB adapter with injection; the internal adapter keeps
  normal connectivity.
- No per-device authorization; `TERMS.md` once.

## Settled

- External attack adapter operations run inside the attack network namespace:
  scan, monitor, capture, deauth, WPS and MAC changes.
- Shared adapter mode is an explicit fallback for no external adapter: a static,
  monitor and injection probe decides which actions are shown. It warns that
  connectivity may drop, uses a transient monitor interface when possible, and
  restores the primary link. It is not called isolated.
- The host only orchestrates; the default path never sends attack frames from
  `wlo1`.

- Attack adapter identity: stable fingerprint (USB path + MAC + phy path),
  stored and revalidated at start; never by `wlanN` or “first USB WiFi”.

- Isolation boundary: the whole wiphy moves; rfkill targets only the attack
  wiphy; regulatory domain is global with a watchdog and restore; never global
  rfkill and never `ip link ... netns` for WiFi.

- Lifecycle: supervisor state machine; create netns, move wiphy, rfkill/regulatory,
  monitor, tools; on kill -9 or unplug, udev/netlink triggers cleanup; recover
  orphan state at next start. No manual cleanup required.

- NetworkManager: only the attack interface is set `managed no` before the
  wiphy move; on stop, `managed yes` and reconnect if it was connected. Never
  touch `wlo1`; never stop NetworkManager globally.

- Internal-link proof: default-route interface, carrier, address, gateway and a
  TCP connect to a known local address, before and after. No internet
  dependency.

## Open

None. Topic 6 is closed.
