# Adapter isolation

Crucible's WiFi attack path moves an external USB WiFi adapter into a dedicated
network namespace and leaves the internal adapter, which carries the default
route, in the host namespace. The invariant is simple to test: the internal
link keeps its address, route, gateway and connectivity throughout an isolated
session.

For the full design and the real-hardware proof, see
[`../plan/architecture.md`](../plan/architecture.md) and
[`proof/sprint-07-wifi.md`](proof/sprint-07-wifi.md).

## Adapter roles

- **External adapter** — the preferred attack radio. It is identified by a
  stable fingerprint (USB path, MAC and phy path), not by a transient `wlanN`
  name. It must report the capabilities an action needs (monitor and/or
  injection).
- **Internal adapter** — the default-route interface (for example `wlo1`). It
  is never put into monitor mode, injection, deauth or WPS by the default path.
- **Shared adapter mode** — an explicit opt-in fallback when no external
  adapter exists. A static/monitor/injection probe fills a capability matrix;
  unproven actions stay hidden and the UI warns that connectivity may drop.
  A transient monitor interface is used where possible and the primary link is
  restored on stop or failure. It is not labelled isolated.

## What the helper does

The app calls `/usr/lib/crucible/crucible-helper` through `pkexec` (or the
optional helper-only sudoers rule). The helper:

1. Reads one typed JSON request with an allowlisted verb; unknown fields and
   oversized requests are rejected. There is no generic `run` verb and no shell.
2. Only touches the selected attack wiphy. It moves the whole wiphy with
   `iw phy <phy> set netns name crucible-attack`; moving a cfg80211 netdev with
   `ip link ... netns` is rejected.
3. Sets NetworkManager unmanaged only for the attack interface and restores
   it on stop. It never stops NetworkManager or `wpa_supplicant` globally and
   never runs `airmon-ng check kill`, `pkill` or `killall`.
4. Targets rfkill changes to the attack wiphy, watches the regulatory domain
   for the session and restores the previous domain on stop.
5. Writes a private journal under `/run/crucible-wifi/` so a crash or kill can
   be recovered on the next start. The helper refuses to touch a non-USB phy
   when recovering a stale namespace without a journal.

The helper is installed root-owned, mode 0755, by the Arch package. Its
capabilities are bounded and privileged tool execution drops to the invoking
user; see [`install.md`](install.md) for the packaged setup.

## Session checks and teardown

- **Start** validates the adapter fingerprint and capabilities, refuses the
  protected internal interface, creates the namespace and moves the wiphy.
- **Monitor** sets the mode inside the namespace and changes channels there.
- **Capture** is bounded by duration and file size and writes private `0600`
  PCAP/CSV evidence; output files belong to the invoking user.
- **Deauth and WPS** require Destructive Safety Mode; deauth is limited to one
  target BSSID (broadcast off by default) and WPS engines never touch global
  processes.
- **Stop** closes tools, restores the wiphy type/MAC/rfkill/regulatory state,
  moves the wiphy back to the host namespace, restores NetworkManager
  management and removes the journal.
- **Crash recovery** is attempted on startup after a stale namespace is
  detected, and `wifi_recover` cleans a stale Crucible namespace.

## Guardrails and proof

The codebase enforces the model with tests and guards:

- `scripts/guards.py` rejects global kills, `ip link ... netns` for WiFi, and
  protected-interface monitor commands, with its own self-tests.
- The Lean model `proofs/WifiModel.lean` is checked against the Rust policy by
  a differential test.
- The real MT7612U proof in [`proof/sprint-07-wifi.md`](proof/sprint-07-wifi.md)
  covers an isolated session with the internal `wlo1` route/gateway intact,
  monitor channel 6, injection probe, 10 s capture, MAC change/restore,
  namespace cleanup, kill -9 recovery, and a hwsim lab handshake cracked to the
  known lab passphrase.
- The adapter inventory on the Toolbox and Doctor pages is read-only.

## Known limits

- Real RF deauth/WPS against a physical lab access point and a physical
  Shared adapter session are not part of the automated CI proof; use
  [`proof/sprint-07-wifi.md`](proof/sprint-07-wifi.md) as the hardware
  procedure and record new results before relying on them.
- Firmware, driver and regulatory-domain behavior vary by adapter; Doctor
  reports the modes a driver claims and the injection probe is the capability
  check that matters.
