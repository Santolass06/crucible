# Network isolation for the external attack adapter

**Status:** research + design note for ADR-003 (attack adapter isolation) and ADR-007
(root helper). No code or host network configuration was changed.

**Baseline measured:** Omarchy/Arch, kernel `7.3.6-17-omarchy`, systemd `262`, iw `6.17`,
iproute2 `7.3.0`, NetworkManager `1.58.1-3`, wpa_supplicant `2.12`, aireplay-ng `1.7`.
The internal radio is `phy0` (`rtw89_8852be`, PCI `0000:02:00.0`) exposed as `wlo1`,
connected on channel 149 (80 MHz). No external USB Wi-Fi adapter was attached during
this research. The host has `mac80211_hwsim` available as a module, and
`CONFIG_NET_NS=y`, `CONFIG_CFG80211=m`, `CONFIG_MAC80211=m`,
`CONFIG_MAC80211_HWSIM=m`, `CONFIG_RFKILL=m`. The default route was confirmed on
`wlo1`.

The requirement is narrow: **the external adapter is moved into a namespace where
capture/deauth/WPS tools can use it, while `wlo1` stays in the host namespace, managed by
NetworkManager, on its normal connection.** The internal adapter must never be usable for
monitor mode, capture, deauth, WPS, or injection, including through a UI bug or a
malicious tool.

---

## 0. Recommendation in one page

This matches the accepted decisions: `stryker-helper` is a `pkexec`-invoked, argv-allowlist
root helper (ADR-007); the attack adapter lives in its own network namespace (ADR-003).
No new long-running root daemon is required for v1.

1. **Keep the host namespace untouched.** `wlo1` stays managed by NetworkManager and keeps
   the default route. Never move `phy0`, never stop NetworkManager, never run
   `airmon-ng check kill`, never run `rfkill unblock all`, never run `iw reg set`.
2. **Move the whole external wiphy, not the netdev.** Use
   `iw phy <phy> set netns name stryker-attack`. `ip link set wlanX netns ...` does not
   work for Wi-Fi: cfg80211 marks wireless netdevs namespace-local/immutable
   (`netns_local` on 6.12, `netns_immutable` on newer kernels), and the rtnetlink move
   returns `EINVAL`. All interfaces of the wiphy follow.
3. **One named namespace per active adapter.** v1 uses `stryker-attack` for the selected
   adapter; multi-adapter later uses `stryker-attack-<adapter-hash>`. The helper creates
   the namespace, moves the phy in, configures the monitor interface and channel, and
   deletes the namespace on stop. The namespace is a *network* boundary, not a user
   boundary.
4. **Run tools as the invoking user.** `stryker-helper` joins the named namespace in a
   forked child, drops to `PKEXEC_UID`/`SUDO_UID`, sets only the ambient capabilities the
   tool needs (`CAP_NET_RAW` for capture/injection, `CAP_NET_ADMIN` only when the tool
   itself must change interface/channel state), `execve`s the allowlisted absolute path,
   and forwards signals. It never runs a shell and never accepts a command string.
5. **The helper owns all Wi-Fi state changes.** It does `rfkill` for the target phy only,
   `nmcli`/D-Bus unmanage, `iw phy set netns`, monitor creation, channel selection,
   type/MAC restore, and NetworkManager handback. Tools inside the namespace get raw
   sockets, not the global plumbing.
6. **Named namespace + explicit recovery.** The netns mount at `/run/netns/stryker-attack`
   keeps the namespace alive across helper invocations. `netns.stop` and `netns.recover`
   are idempotent: kill processes in the namespace, move the phy back to `init_net`,
   restore managed mode/MAC, delete the namespace. `netns.recover` runs at app start and
   from the boot recovery unit, and explicitly after a detected crash; it is not run on
   every `netns.exec` (that would kill an active job).
7. **`rfkill` and the regulatory domain are global, not namespaced.** The helper checks
   and unblocks only the target phy's rfkill index (hard block aborts); it never changes
   the global regdomain. Tools get `CAP_NET_ADMIN` only when unavoidable; if they do, note
   the residual risk and prefer the stronger user-namespace variant in §4.10.
8. **Safe mode is a helper-side invariant, not a UI setting.** The default-route
   interface, any PCI/onboard phy, any phy with a non-link-local address or an active NM
   connection, and `wlo1` are protected. Only an enrolled USB adapter with monitor and
   `set_wiphy_netns` support is selectable. No production override.
9. **Test with `mac80211_hwsim` in a VM**, then a spare USB adapter on an isolated lab AP.
   `veth` is only for namespace/control-plane tests; it cannot emulate monitor mode or
   injection. CI uses fake runners; kernel-module tests run in a VM/self-hosted runner.
10. **Authorization is a first-run Terms gate, not a per-action prompt** (ADR-010).
    Deauth/WPS are destructive/availability functions and are gated by the global
    Destructive Mode (ADR-011), not by per-target consent. The helper still validates the
    target, count, channel, and argv for every job.

A stronger, optional design is described in §4.10: a namespace owned by a child user
namespace, with tools running as root inside that user namespace (host sees the invoking
UID). It closes the global regdomain/rfkill residual even when a tool needs
`CAP_NET_ADMIN`, but it adds user-namespace complexity and should be a separate ADR if the
threat model requires it. It is not required for v1.

---

## 1. Invariants and threat model

### 1.1 Invariants

| ID | Invariant | Enforcement |
|---|---|---|
| I1 | `wlo1` stays in the init netns, managed by NM, with an unchanged default route | Helper never resolves a target to phy0; operations are on an explicitly enrolled USB phy; host connectivity probe before/after |
| I2 | No protected phy is ever inside the attack namespace | Safe-mode predicate in helper, re-checked at each step; PCI/onboard/route-owning phys denied |
| I3 | Tools cannot see or address host interfaces | Netns is the only interface view; nl80211/rtnetlink dumps are netns-filtered |
| I4 | The adapter is returned to the host after normal stop or crash | `netns.stop`/`netns.recover`, kernel netns-exit return, journal, type/MAC restore |
| I5 | Global state (regdomain, rfkill, modules, USB power) is not silently changed | Helper snapshots; target-only rfkill; no `iw reg set`; no module reload; no global unblock |
| I6 | A tool failure cannot leave the host without Wi-Fi | `wlo1` is never a target; helper validation; namespace contains only the attack phy |
| I7 | The UI cannot turn a protected interface into an attack interface | Typed adapter IDs, enrollment, helper-side validation, no ifname from UI |
| I8 | Every privileged action is attributable | audit JSONL with UID, verb, adapter fingerprint, argv, channel/BSSID, result |

### 1.2 Trust boundaries

- **Tauri webview / frontend:** untrusted for privilege purposes; may process hostile SSIDs,
  capture names, or CVE content.
- **Tauri Rust backend (user):** trusted to call the helper, not trusted with root.
- **`stryker-helper` (root, pkexec):** trusted, small, audited; the only component with
  host `CAP_NET_ADMIN`/`CAP_SYS_ADMIN`. It validates a JSON request and an argv array,
  never runs a shell, and never accepts an interface name from the client.
- **Tools (invoking UID, ambient caps):** third-party native programs; can be buggy or
  compromised. The namespace must contain only the attack phy.
- **Kernel, driver, firmware:** not trusted for high-assurance use. A USB Wi-Fi firmware
  bug is a kernel-level risk; the only stronger boundary is a VM with USB passthrough.

**Authorization policy (ADR-010/ADR-011):** `TERMS.md` is accepted once at first run;
there is no per-action or per-target consent modal. Deauth/WPS/availability functions are
destructive and require the global Destructive Mode. The helper still rejects broadcast
deauth by default, enforces bounded counts, and audits every target. The user is
responsible for owning or being authorized to test the network.

---

## 2. Approaches compared

| Approach | Isolation from host | Works with Wi-Fi? | Host Wi-Fi risk | Complexity | Verdict |
|---|---|---|---|---|---|
| NM `managed no` + `iw dev set type monitor` in host netns | None; same netns | Yes, any mac80211 monitor-capable driver | Medium: NM/wpa_supplicant races; tools can open `wlo1`; reg/rfkill shared | Low | Quick dev/fallback only |
| Move **wiphy** to a named netns (`iw phy ... set netns name`) | Strong at network layer; tools see only that phy | Yes for mac80211 drivers with `WIPHY_FLAG_NETNS_OK`; not all fullmac drivers | Low if cleanup is correct; global reg/rfkill still shared | Medium | **Primary (ADR-003)** |
| Move netdev with `ip link set wlanX netns` | N/A | **No** — wireless netdevs are namespace-local/immutable; returns `EINVAL` | None (fails) | Low | Do not use |
| udev rule | None; runs in init ns | Only naming/marking; not a supported netns mechanism | Race-prone if it runs `ip`/`iw` | Low | Naming/`NM_UNMANAGED` marker only |
| `pkexec` one-shot helper + named netns | Network isolation; tools as invoking UID | Yes | Low; residual global caps | Medium | **Project baseline (ADR-007)** |
| D-Bus helper daemon + systemd transient units | Strong lifecycle; optional userns | Yes | Low | High; new ADR | Future hardening |
| `mac80211_hwsim` | Virtual radios; can be moved to netns | Yes, simulated 802.11; no RF/firmware/rfkill | None (test only) | Low | Dev/test primary |
| `veth` pair | Netns plumbing | **No** — Ethernet only, no monitor/injection | None | Low | Control-plane tests only |
| `unshare` / `nsenter` / `setns` | Primitives | Yes, combined with wiphy move | Low | Low | Helper internals/debug |
| USB passthrough to VM | Strongest: separate kernel, regdomain, rfkill, firmware | Yes, VM sees a real USB adapter | None to host Wi-Fi | High | Fallback/high-assurance |
| Rootful container joining netns | Same as netns, plus image | Only if phy moved by host root | Low | Medium | No advantage over helper+netns |

### 2.1 NM `managed no` + monitor in the host namespace

```sh
nmcli device set wlan1 managed no
ip link set wlan1 down
iw dev wlan1 set type monitor
ip link set wlan1 up
iw dev wlan1 set channel 6
```

It works, and it is sometimes the only option for a driver without
`WIPHY_FLAG_NETNS_OK`. But it provides no isolation: the attack tool runs in the same
netns as `wlo1`, can be pointed at `wlo1` by a bug, and shares the global regulatory
domain and rfkill state. NetworkManager can re-manage the device on restart or udev
change; `wpa_supplicant` can race it; `airmon-ng check kill` kills NetworkManager and can
drop `wlo1`. Use only as a last-resort compatibility mode, with a wrapper that validates
the interface's phy and refuses protected phys.

### 2.2 Whole-wiphy namespace (primary)

```sh
ip netns add stryker-attack
ip netns exec stryker-attack ip link set lo up
ip link set wlan1 down                   # all wiphy interfaces must be down
iw phy phy1 set netns name stryker-attack
ip netns exec stryker-attack iw dev
```

Three target forms:

- `iw phy phy1 set netns name stryker-attack` — opens `/run/netns/stryker-attack`.
  Convenient and persistent across helper invocations; this is the project baseline.
- `iw phy phy1 set netns <pid>` — target is a live process's netns; useful for an
  anonymous namespace but requires a holder process.
- Netlink `NL80211_CMD_SET_WIPHY_NETNS` with `NL80211_ATTR_NETNS_FD` (219) or
  `NL80211_ATTR_PID` (82) — the race-free implementation if the helper holds an fd.

The kernel requires `WIPHY_FLAG_NETNS_OK`; mac80211 sets it for all mac80211 drivers
[`net/mac80211/main.c` R10]. Practical capability check:

```sh
iw phy phy1 info | grep set_wiphy_netns
```

On this host, `iw phy phy0 info` advertises `set_wiphy_netns` and monitor mode; `phy0` is
protected and must never be moved. A USB adapter without the command fails with
`Operation not supported (-95)`.

### 2.3 `ip link set wlanX netns ...` fails

Wireless netdevs are created namespace-local/immutable because the wiphy, not the netdev,
is the namespace-aware object. On Linux 6.12 the flag is `netns_local`; newer kernels
renamed it `netns_immutable`. `dev_change_net_namespace()` rejects the netdev with
`EINVAL` [R7][R9]. Only the wiphy move is supported. This is a common source of
"Invalid argument" errors in guides.

### 2.4 udev rules

udev is a device manager, not a network configuration tool. It can assign names and set
properties, but it has no supported "move this wiphy to a netns" action. `RUN+=` executes
in the udev worker's context (systemd-udevd runs with `PrivateMounts=yes` on this host),
during device add, and races with cfg80211 registration and NetworkManager. A named
namespace created from a udev `RUN` can even be invisible to the host mount namespace,
because the bind mount is made in udev's private mount namespace.

Use udev only for:

- stable, human-friendly names via a systemd `.link` file (`[Match] Path=usb-...`,
  `[Link] Name=wlan-attack0`) [R18];
- the `NM_UNMANAGED=1` udev property as a marker [R21].

Do **not** use udev to run `ip`, `iw`, `rfkill`, or `nmcli`.

### 2.5 `pkexec` helper vs D-Bus daemon vs systemd

| Model | Start cost | Supervision | Crash recovery | Fits ADR? | Notes |
|---|---|---|---|---|---|
| `pkexec stryker-helper` per verb (JSON stdin) | One polkit/sudo check per call; passwordless rule can remove prompts | Helper lives for `netns.exec` duration, forwards signals | Named ns persists; `netns.recover` at next start | **Yes (ADR-007)** | No long-lived root daemon; app must call recover |
| D-Bus system service | One authorization per session; low latency | Daemon can supervise workers/units | `BindsTo`/journal | No (new ADR) | Better UX; larger attack surface |
| systemd transient unit per worker | systemd authorization | cgroups, `Type=notify` | Kernel auto-returns on unit stop | No (new ADR) | Strongest lifecycle; more moving parts |

For this project, keep the `pkexec` model. The helper can still be robust: it owns the
namespace and performs all privileged interface operations; `netns.exec` joins the
namespace and drops to the invoking UID. If the app later needs continuous supervision, a
D-Bus/systemd design can replace the transport without changing the namespace invariants.

### 2.6 `mac80211_hwsim`

`mac80211_hwsim` is "yet another hardware driver" for mac80211 and simulates radios by
copying frames between radios on the same channel [R1]. It supports monitor mode and
injection between simulated radios, creates a global `hwsim#` monitor netdev, and allows
any channel regardless of regulatory rules [R1]. It is the primary development target
because it exercises the real mac80211/cfg80211 netns path without touching `wlo1`.

It does not simulate USB transport, firmware load/crash, rfkill, real regulatory
enforcement, real RF loss/retries, or driver-specific injection quirks. It is a
lifecycle/plumbing test, not an RF fidelity test.

### 2.7 `veth` pairs

A veth pair is an Ethernet pipe between namespaces. It is useful to test the helper's
namespace plumbing, socket passing, and cleanup, but it cannot create a wiphy, monitor
interface, radiotap frames, or injection. Do not use veth as a stand-in for Wi-Fi in
capture/deauth tests.

### 2.8 `unshare` / `nsenter` / `setns`

- `unshare(CLONE_NEWUSER | CLONE_NEWNET)` creates a user namespace and a network namespace
  owned by it. This is the optional hardening path in §4.10.
- `setns(fd, CLONE_NEWNET)` requires `CAP_SYS_ADMIN` in the target netns's user namespace
  [R15]. The root helper has it in the init userns; a tool dropped to the invoking UID does
  not, so it cannot re-enter the host netns.
- `nsenter --net=/run/netns/stryker-attack ...` is for debugging and emergency cleanup; it
  is not a security boundary by itself.
- `unshare -Urn sh -c 'id; ip link'` was verified on this host: inside, `uid=0` maps to
  host uid 1000, only `lo` exists, and `CAP_NET_ADMIN` can create a dummy interface. This
  is a safe smoke test that does not alter host networking.

### 2.9 USB passthrough to a VM

For a driver without `WIPHY_FLAG_NETNS_OK`, for a firmware you do not trust, or for the
strongest isolation, pass the USB adapter through to a QEMU/KVM guest and run the attack
tools there. The guest has its own kernel, rfkill, regulatory domain, and driver; the host
only enumerates the USB device. The cost is a VM image, USB controller/passthrough
configuration, capture-file transfer (virtiofs/9p), and a helper/worker bridge inside the
guest. This is a legitimate fallback, not a failure.

---

## 3. Kernel mechanics: what actually happens

### 3.1 wiphy vs netdev

A wiphy is the radio; netdevs are its interfaces. The namespace is a property of the
wiphy (`wiphy_net()`), and cfg80211 moves the whole wiphy:

- `cfg80211_switch_netns()` checks `WIPHY_FLAG_NETNS_OK`;
- for each wdev, `cfg80211_switch_wdev_netns()` temporarily clears the namespace-local
  flag, calls `dev_change_net_namespace()`, then restores it;
- all interfaces follow the wiphy; they are closed during the move
  (`dev_change_net_namespace()` calls `netif_close()`), so bring them down first to match
  the documented requirement and avoid surprises;
- if one interface fails to move, the operation is rolled back. The netns-exit path on
  current kernels uses a forced variant that may unregister interfaces that cannot move
  [R7][R9].

`NL80211_CMD_SET_WIPHY_NETNS` documentation says all devices associated with the wiphy
must be down and will follow [R6]. The helper should bring every interface of the target
wiphy down before the move.

### 3.2 Namespace visibility and capability checks

nl80211 dumps filter by the socket's netns:
`for_each_rdev(rdev) { if (!net_eq(wiphy_net(&rdev->wiphy), sock_net(skb->sk))) continue; ... }`
[R8]. That is why `iw dev` inside `stryker-attack` sees only the attack phy, not
`phy0`/`wlo1`. rtnetlink is likewise netns-scoped. A tool in the namespace cannot address
`wlo1` by name, ifindex, or wiphy index.

Generic-netlink permissions are the second half of the boundary [R12]:

- `GENL_ADMIN_PERM` checks `CAP_NET_ADMIN` in the **init** user namespace
  (`netlink_capable()` → `netlink_ns_capable(skb, &init_user_ns, ...)`).
- `GENL_UNS_ADMIN_PERM` checks `CAP_NET_ADMIN` in the **socket netns's** user namespace
  (`netlink_ns_capable(skb, net->user_ns, ...)`).

`NL80211_CMD_REQ_SET_REG` (global regulatory hint) is `GENL_ADMIN_PERM`; most per-phy
operations (`SET_INTERFACE`, `TRIGGER_SCAN`, `SET_CHANNEL`, `SET_WIPHY_NETNS`) are
`GENL_UNS_ADMIN_PERM` [R8]. With the project baseline (init-userns namespace, tools as
invoking UID), a tool granted `CAP_NET_ADMIN` has it in the init userns and can therefore
change the global regdomain. The helper minimizes this by doing monitor/channel setup
itself, but channel-hopping capture, scan, and WPS tools still need `NET_ADMIN`; the
capability matrix in §4.3 and the optional userns variant in §4.10 are the two responses.

`NL80211_CMD_SET_WIPHY_NETNS` additionally requires `CAP_NET_ADMIN` in the **target**
netns's user namespace on current kernels [R8]. Linux 6.12 does not have that target check.

In the primary design, a tool granted `CAP_NET_ADMIN` has it in the init userns, so the
target check does not stop that tool from returning **its own** phy to `init_net`; it still
cannot see or move `phy0`, because its nl80211 view is the attack netns. That is a
cleanup/DoS issue, not a path to the host radio; `netns.recover` and the NM rule contain
it. In the optional userns design, the tool has no init-userns capability, so it cannot
move the phy to the host at all.

### 3.3 Namespace lifetime and return of the phy

`network_namespaces(7)`: a physical device lives in exactly one netns; when the netns is
freed (last process exits), physical devices return to the **initial** netns, not the
parent's [R14]. cfg80211 installs a per-net exit hook that switches every wiphy owned by
the dying netns back to `init_net` [R7]; newer kernels use a forced variant that can
unregister an interface that cannot move, while 6.12 uses the normal switch. This is the
safety net for a worker/tool crash.

Caveats for the project baseline (named namespace):

- A **named** netns held open by `/run/netns/stryker-attack` is not freed just because the
  tool or helper died; the phy stays there until the bind mount is removed. `ip netns del`
  refuses while processes use it; `ip netns pids stryker-attack | xargs kill` first, then
  delete [R13]. This is why `netns.stop` and `netns.recover` are mandatory.
- When the forced path cannot move an interface, cfg80211 may unregister that interface;
  the phy returns but the netdev may be gone. Recovery must recreate it with
  `iw phy <phy> interface add <name> type managed`, or let `.link` naming recreate it on
  the next add event. Identify by phy/permanent MAC, never by saved ifname.
- An anonymous netns (owned by a live holder process) self-cleans when the process dies;
  that is the optional stronger variant, not the named-namespace baseline.

### 3.4 Regulatory domain is global

The default regulatory domain is a single global `cfg80211_regdomain` in cfg80211; the
documentation describes "one regulatory domain to be used as the central core regulatory
domain all wireless devices should adhere to" [R4][R7]. `iw reg get` on this host shows a
single global country (`PT`). Moving a wiphy to a netns does **not** create a new
regulatory domain, and `iw reg set` changes the host's domain for all radios, including
`wlo1`.

Nuance: some drivers use `WIPHY_FLAG_SELF_MANAGED_REG` and expose a per-wiphy domain;
`iw reg get` can show a per-phy block for those. Do not rely on it. Treat the regulatory
domain as host-global.

Consequences:

- Channel availability for the attack adapter depends on the host country and the
  adapter's EEPROM/regulatory self-management.
- DFS and `NO-IR` channels must not be used for injection. `iw reg get` and
  `iw phy <phy> channels` show DFS/NO-IR/disabled flags; parse them before offering a
  channel.
- An AP's country IE can trigger a regdomain change while the host is associated. The
  helper should subscribe to `NL80211_CMD_REG_CHANGE` and abort a session if the domain
  changes; silently re-tuning the attack radio is worse than stopping.
- The helper must never expose `iw reg set` as an argv; a tool granted `CAP_NET_ADMIN`
  could still issue the netlink command. Keep `NET_ADMIN` scoped to the allowlisted tools
  that need channel/scan control, watch for `NL80211_CMD_REG_CHANGE`, and use the userns
  variant if the residual is unacceptable.

### 3.5 rfkill is global

rfkill is a single global class and a misc device `/dev/rfkill`; there is no per-netns
rfkill. `rfkill list` shows all radios, including `phy0` and the external phy. On this
host `/dev/rfkill` is `crw-rw-r-- root:rfkill`; sysfs `soft`/`state` writes check
`capable(CAP_NET_ADMIN)`, which is init-userns-root [R11].

Consequences:

- `rfkill block wifi` / airplane mode blocks **both** adapters and kills `wlo1`.
- `airmon-ng start` calls `rfkill unblock` on the target phy; a bug or a broad
  `rfkill unblock all` can unblock the internal radio too. Do not call it from the app.
- The helper may unblock only the enrolled external phy, and must restore the prior soft
  state on cleanup. Hard block cannot be overridden; abort with a clear error.
- The tool process should not have `/dev/rfkill` access. The helper handles rfkill
  before/after the job; if a tool needs `rfkill`, it is the wrong tool for this app.
- `systemd-rfkill.service` restores the saved rfkill state at boot; do not fight it.

### 3.6 NetworkManager and wpa_supplicant

NetworkManager has no mainline support for managing devices in arbitrary network
namespaces. It operates on devices visible in its own netns (the init netns). When the
wiphy moves, the netdev disappears from NM's view; NM emits device-removed and stops
managing it. It cannot follow it into `stryker-attack`.

On return, NM may auto-connect a known profile, changing the adapter's channel, MAC, and
state before the helper can restore it. Therefore:

- runtime `nmcli device set <if> managed no` (or D-Bus `SetManaged(false)`) before every
  move;
- optional persistent `[device-...] match-device=mac:<permanent-MAC> managed=0`, which is
  overridable at runtime with `nmcli device set <if> managed yes` [R20];
- never rely on runtime unmanage alone for crash safety: it is lost on NM restart;
- do not use `[keyfile] unmanaged-devices=` if handback is wanted: it is "strictly
  unmanaged" and cannot be overruled by `nmcli device set ... managed yes` [R20].

`wpa_supplicant` is also netns-scoped. The host instance (started by NM) loses the device
when it moves. If a function needs a supplicant (e.g., managed WPS), run a **private**
instance with its own control socket inside `stryker-attack`:

```sh
wpa_supplicant -Dnl80211 -i wlan1 -c /run/stryker/wpa.conf \
  -C /run/stryker/wpa -P /run/stryker/wpa.pid
wpa_cli -p /run/stryker/wpa -i wlan1 status
```

Do not use the host's `/run/wpa_supplicant` control socket or D-Bus supplicant; they are
host-scoped and can race NM.

### 3.7 USB, firmware, hotplug, power

- USB is not namespaced. Moving the wiphy does not move the USB device; the USB bus,
  firmware, and reset path stay host-global.
- Firmware is loaded at probe time in the host kernel. Moving the wiphy does not reload
  it. A firmware crash makes the phy disappear; the helper cannot recover it from inside
  the namespace.
- Hotplug returns a new phy to the **init** netns. A session cannot survive an unplug;
  abort and let the user re-enroll/restart. Do not auto-move a newly probed device from
  udev.
- USB autosuspend/power save can cause monitor capture gaps. For the session, set the
  device's `power/control` to `on` (USB power management docs [R35]) and
  `iw dev <if> set power_save off`; restore both on cleanup. This is host-global per USB
  device, not per netns, so the helper does it deliberately for the target only.
- Driver/module reload (`modprobe -r`, unbind) is host-global and can reset other adapters
  of the same driver. Do not do it automatically. If a firmware reset is unavoidable, make
  it an explicit admin action and re-run adapter discovery.

### 3.8 Channel control and interface combinations

Most mac80211 drivers have one channel per wiphy at a time. This host's `phy0` reports:

```
valid interface combinations:
  #{ managed } <= 1, #{ AP, P2P-client, P2P-GO } <= 1,
  total <= 2, #channels <= 1
```

So a monitor interface, a managed interface, and an AP interface on the same phy must all
share one channel. A capture/scan hop and a deauth on another channel cannot run
concurrently on one radio; the app needs a per-phy channel lease/arbiter. Multi-adapter
setups are what allow simultaneous multi-channel work.

Channel-setting failures (`-EINVAL`/`-ERANGE` from `iw dev set channel`) are normal when
the channel is disabled by the current regdomain, is DFS/NO-IR for TX, or conflicts with
another interface. Validate against `iw reg get` + `iw phy <phy> channels` before starting
the tool, and surface a clear error rather than retrying blindly.

### 3.9 Monitor mode and frame injection are best effort

The Linux wireless documentation says monitor mode is passive and hands all incoming
frames to the host, but "monitor mode interfaces always work on a best effort basis"; with
mac80211 it is also possible to transmit in monitor mode (packet injection) [R3]. The
kernel injection documentation says mac80211 allows arbitrary packets down a monitor
interface in radiotap + 802.11 format [R2]. That is the mac80211 contract, not a hardware
guarantee:

- the driver must implement TX on a monitor vif; some drivers/firmwares accept monitor RX
  but drop injected frames;
- rate/bandwidth support varies; fall back to basic rates if HT/VHT injection fails;
- no ACK is expected; `aireplay-ng --test` is the practical probe;
- `iw dev <if> set monitor control` includes control frames (useful to observe deauth);
- 802.11w/PMF can make deauth ineffective even with perfect injection;
- USB latency and power save affect injection timing.

Never advertise "injection: yes" based only on `iw phy` advertising monitor mode. Run a
probe on an isolated lab AP or hwsim and store the result per adapter/firmware.

### 3.10 Failure matrix

| Symptom | Likely cause | Design response |
|---|---|---|
| `iw phy phy1 set netns` → `Operation not supported (-95)` | Driver lacks `WIPHY_FLAG_NETNS_OK` (fullmac/cfg80211-only, some out-of-tree) | Refuse session; recommend a mac80211 adapter or VM passthrough |
| `ip link set wlan1 netns` → `Invalid argument` | Wireless netdev is namespace-local/immutable | Use `iw phy`, never `ip link` |
| `iw phy ... set netns` → `Device or resource busy` | Interface up / driver refuses; or target pid gone | Bring all wiphy interfaces down; re-resolve target; retry once |
| Phy disappears from host but no interface in namespace | Move succeeded; interface got renamed or unregistered | Discover by permanent MAC; recreate with `iw phy ... interface add` if needed |
| Host `wlo1` disconnects when session starts | `rfkill block wifi`, `iw reg set`, NM killed, or wrong phy moved | Forbid global ops; target-only rfkill; safe-mode predicate; abort on reg change |
| NM reconnects attack adapter on cleanup | Runtime unmanage lost / NM restart / auto-connect profile | Persistent `[device] managed=0` by permanent MAC; explicit handback |
| Capture stops after a few seconds | USB autosuspend, power save, firmware crash | `power/control=on`, `set power_save off`, watchdog; abort on phy removal |
| `iw dev set channel` fails | Regdomain/DFS/NO-IR or channel conflict | Validate channel; per-phy lease; user-visible error |
| Deauth has no effect | PMF/802.11w, wrong channel, injection not supported, AP ignores | Probe injection; report PMF; never claim success without capture evidence |
| WPS tool cannot switch channel | Reaver built without libnl3 (README warns modern kernels/wext channel switching) | Build with libnl3; set channel in helper before launch; verify |
| Namespace contains `wlo1` | Move failed or wrong namespace joined | Assert `iw dev` in namespace has only the expected phy; abort if any protected iface appears |
| Orphan `stryker-attack` after crash | Named netns mount outlived tool/helper | `netns.recover`; kill pids; move phy back; delete ns |
| Adapter returned as monitor after cleanup | Tool/helper died before restoring type | Recovery: `ip link set down; iw dev set type managed`; verify by phy/MAC |

---

## 4. Recommended architecture

### 4.1 Components

```
┌──────────────────────────── host netns (init) ─────────────────────────────┐
│                                                                            │
│  wlo1 (phy0, PCI rtw89) ── NetworkManager ── default route ── Internet      │
│       ▲ never moved, never an attack target                                │
│                                                                            │
│  Tauri Rust backend (user)                                                 │
│       │  JSON request via pkexec stdin                                     │
│       ▼                                                                    │
│  stryker-helper (root, argv allowlist, no shell)                           │
│       │  • enumerate/enroll adapter   • rfkill target only                 │
│       │  • nmcli/D-Bus SetManaged(false)                                   │
│       │  • netns.start: ip netns add stryker-attack; iw phy set netns     │
│       │  • netns.exec: setns, drop to PKEXEC_UID, ambient caps, execve     │
│       │  • netns.stop/recover: kill pids, phy back, restore, delete ns     │
│       │                                                                    │
│       └── named netns /run/netns/stryker-attack                            │
│              ┌──────────────── attack namespace ────────────────────────┐  │
│              │  mon0 (monitor, ch 6) ── capture / deauth / WPS tools   │  │
│              │  wlan1 (managed, down)                                  │  │
│              │  lo                                                     │  │
│              └─────────────────────────────────────────────────────────┘  │
│                         ▲ iw phy phy1 set netns name stryker-attack        │
│  external USB adapter (phy1) ── moved; invisible in host netns             │
└────────────────────────────────────────────────────────────────────────────┘
```

The namespace is a network boundary. It is **not** a full security boundary for a tool
that is granted `CAP_NET_ADMIN` in the init userns; the helper keeps that grant narrow
(only tools that need channel/scan control), and §4.10 describes the stronger boundary.

### 4.2 Adapter identity and enrollment

Do not identify an adapter by `wlanN` or `phyN`: names are reused, `.link` can rename, and
`phyN` indexes are recycled after replug. Build a fingerprint from stable sysfs/udev
properties:

- USB port path: `ID_PATH` (`usb-0000:00:14.0-2.1`) or the resolved sysfs path of the USB
  device;
- USB VID:PID, serial (if present), manufacturer/product strings;
- permanent MAC (`IFLA_PERM_ADDRESS` / `ethtool -P`), not the current randomized MAC;
- driver name (`ID_NET_DRIVER` or `/sys/class/net/<if>/device/driver`);
- all wiphys/netdevs that belong to the USB device.

```
adapter_id = sha256("usb:" || id_path || ":" || serial || ":" || vid || ":" || pid
                   || ":" || perm_mac)
```

Enrollment is an explicit admin action (polkit `auth_admin` or the project's passwordless
helper rule): the helper records the fingerprint, permanent MAC, expected capabilities, and
the optional persistent NM isolation rule. A changed serial/port/MAC means "new adapter,
re-enroll"; never silently update a fingerprint.

Group multiple wiphys of one USB device into one adapter. Most USB adapters expose one phy;
some expose two (dual-radio). v1 moves the selected adapter's phy group into one namespace.

### 4.3 Namespace lifecycle

The project helper has four netns verbs. They are idempotent and journaled.

**`netns.start`**

1. Validate the request: adapter fingerprint enrolled; safe-mode predicate passes; host
   default route is not the target; `iw phy` advertises monitor + `set_wiphy_netns`;
   `rfkill` hard block false.
2. Snapshot: NM state, iftype, MAC, MTU, power save, USB `power/control`, rfkill soft state,
   regdomain. Write `/var/lib/stryker/netns/<id>.json` atomically.
3. `nmcli device set <if> managed no` (or D-Bus `SetManaged(false)`); wait for state
   `unmanaged`/reason; do not stop NM.
4. Bring **every** interface of the target wiphy down. Verify no IP/default route on the
   target.
5. `rfkill unblock <target-rfkill-id>` only if soft-blocked; abort on hard block. Record
   prior state.
6. `ip netns add stryker-attack`; `ip netns exec stryker-attack ip link set lo up`.
7. `iw phy <phy> set netns name stryker-attack`; verify the host no longer lists the phy
   and the namespace does.
8. Inside the namespace: identify the interface by permanent MAC; `ip link set down`;
   `iw dev <if> set type monitor` (or create `mon0` with
   `iw phy <phy> interface add mon0 type monitor`); `ip link set up`; set channel
   (validated against regdomain/DFS/NO-IR).
9. Record `started` with the namespace name, ifname, MAC, channel; return success.

If any step fails: run the `netns.stop` cleanup path, restore NM/rfkill, and return a typed
error. Never leave a partially prepared adapter without a journal entry.

**`netns.exec`**

1. Validate: namespace exists; tool path is absolute and allowlisted; argv is a
   `Vec<String>` with no NUL; target/channel/count are within policy; requested caps are a
   subset of `{CAP_NET_RAW, CAP_NET_ADMIN, CAP_NET_BIND_SERVICE}`.
2. `fork()`. In the child:
   - `setns(open("/run/netns/stryker-attack"), CLONE_NEWNET)`;
   - set supplementary groups from the invoking UID's account, **excluding** `rfkill`
     (and any other device-control group the tool does not need);
   - `setresgid`/`setresuid` to the invoking UID/GID (`PKEXEC_UID` or `SUDO_UID`);
   - keep only the requested ambient capabilities (`PR_SET_KEEPCAPS`, `capset`,
     `PR_CAP_AMBIENT_RAISE`); set `PR_SET_NO_NEW_PRIVS`;
   - `chdir` to the requested working directory; clear the environment except a small
     allowlist; `execve` the absolute tool path.
3. Parent: set the child in its own process group, stream stdout/stderr as JSONL events,
   forward SIGINT/SIGTERM to the group, wait and reap, then return the exit status.
4. Output files are created by the tool as the invoking UID; if the helper creates a
   directory, it `chown`s it to the invoking UID. No root-owned capture files.

**Capability matrix.** Most native Wi-Fi tools do more than open a raw socket: they set
the interface type, hop channels, or scan, all of which need `CAP_NET_ADMIN` in the
init userns because the project's namespace is owned by the init userns. The helper
should grant it per allowlisted tool, after doing everything it can itself:

| Function/tool | `NET_RAW` | `NET_ADMIN` | Why |
|---|---|---|---|
| `aireplay-ng --test` / `--deauth` | yes | usually no | Injection after helper pre-sets monitor/channel; test the tool's startup path |
| `airodump-ng` capture/hopping | yes | yes | It changes channel and scans itself |
| `hcxdumptool` | yes | yes | Channel control/hopping |
| `wash` | yes | yes | Scan/hop |
| `reaver` | yes | yes | Channel switching (libnl3) |
| `wpa_supplicant` managed WPS | yes | yes | Association/channel management |
| `iw dev ... scan` | no | yes | Run through the helper as a root-only action, or allowlist `iw` with fixed args |
| `tcpdump` on a pre-set monitor | yes | no | Passive capture |
| `iw dev set type/channel` | — | helper only | Never a tool argv |

`CAP_NET_BIND_SERVICE` is only for tools that bind privileged ports; not relevant to
Wi-Fi.

Residual risk: a tool granted `NET_ADMIN` in the init userns can issue
`NL80211_CMD_REQ_SET_REG` and change the global regdomain, even though the helper never
offers `iw reg set`. It could also open `/dev/rfkill` if the invoking user is in the
`rfkill` group, so the helper drops that supplementary group. Mitigations: allowlist only
reviewed tool versions; keep `iw` out of tool argv except fixed helper actions; subscribe
to `NL80211_CMD_REG_CHANGE` and abort; audit the caps in every job. If the threat model
cannot accept this, use the §4.10 variant (userns-owned namespace), where
`GENL_ADMIN_PERM` fails with `-EPERM`.

**`netns.stop`**

1. Stop the job (if any): SIGINT to the process group, wait under the shared patience,
   SIGKILL; close pcap writers.
2. `ip netns pids stryker-attack` → kill any remaining processes (the tool may have
   forked).
3. Move the phy back: `ip netns exec stryker-attack iw phy <phy> set netns 1` for each
   phy of the adapter (or a helper child that `setns` and issues the same). Verify host
   `iw phy` lists them.
4. Delete the namespace: `ip netns del stryker-attack`.
5. Host-side restore: `ip link set <if> down`; `iw dev <if> set type managed`; restore
   permanent MAC if changed; `iw dev <if> set power_save on`; restore USB
   `power/control`; restore rfkill soft state.
6. NM: restore the state captured in the journal. If the adapter was managed and connected
   before the job, `nmcli device set <if> managed yes` (and optionally reactivate the
   saved profile); if it was deliberately unmanaged, leave it unmanaged. A persistent
   `[device] managed=0` rule is opt-in for crash safety; `net.managed mode=handback`
   overrides it at runtime.
7. Close journal; audit result.

**`netns.recover`**

Idempotent superset of stop: if `/run/netns/stryker-attack` exists, kill pids, move the
phy back if it is still there, delete the namespace; if the phy is already in the host,
restore type/MAC/NM/rfkill; close stale journals. Run at app start, from a boot recovery
unit, and explicitly after a detected crash — never automatically on every `netns.exec`.
If the journal is missing, recover may only clean a phy that is an enrolled USB adapter
and is the sole wireless phy in the namespace; otherwise leave it and report manual
recovery. Never touch a protected phy.

### 4.4 Session state machine

| State | Actions | Failure handling |
|---|---|---|
| `Validating` | Resolve fingerprint; `iw phy`; monitor + `set_wiphy_netns`; host route; enrollment; rfkill hard block | Typed error; no changes |
| `Preparing` | Snapshot; journal; `rfkill` target; NM unmanage; all wiphy ifaces down | Roll back NM/rfkill; close journal |
| `Starting` | `ip netns add`; lo up; `iw phy set netns name`; verify | `netns.stop`; restore; verify |
| `Monitor` | Identify iface by MAC; type monitor; up; channel; monitor flags | Stop; kernel return; restore |
| `Running` | `netns.exec` tools; channel leases; capture/deauth/WPS | Stop job; keep namespace on non-fatal errors |
| `Stopping` | Signal tools; kill pids; phy back; delete ns; restore type/MAC/power/rfkill | `netns.recover`; escalate |
| `Recovering` | Journal-driven cleanup after crash | Mark recovered; notify UI |
| `Host` | Namespace gone; adapter unmanaged or handed back; journal closed | — |

The journal is the source of truth. Write it atomically (`tempfile` + `fsync` + `rename` +
`fsync` directory) before each transition. Include `phase`, adapter fingerprint, phy,
expected MAC, namespace name, job PIDs, original iftype/MAC/NM/rfkill/power state, and a
timestamp.

### 4.5 Crash recovery

| Crash point | What remains | Recovery |
|---|---|---|
| Before phy move | NM unmanaged, ifaces down, journal `Preparing` | `netns.stop`; restore NM/rfkill; close journal |
| After `ip netns add`, before move | Empty namespace; phy host | `netns.stop`; delete ns; restore |
| After move, tool running | Named ns holds phy; tool may hold socket | `netns.recover`: kill pids, phy back, delete ns, restore |
| Tool crash | Namespace + phy remain; no tool | `netns.stop`/`recover` |
| Helper SIGKILL | Namespace + phy remain; journal | Next helper/app `netns.recover`; a boot-time oneshot can run it |
| App crash | Namespace persists; tool may continue | Next app start `netns.recover`; optional boot oneshot |
| Host reboot | Netns gone; adapter probes into host | At boot `.link`/NM config keeps it unmanaged; close stale journals; no auto-session |
| USB unplug | Phy unregisters; namespace may remain empty | `netns.stop`; delete ns; journal failed; on replug new fingerprint/enroll |
| Driver hang / uninterruptible stop | Namespace may not delete | Kill pids, retry; if still stuck, document manual reboot; never touch `wlo1` |
| Orphan `/run/netns/stryker-attack` | Mount holds ns | `ip netns pids ... \| xargs kill`; `ip netns del`; verify phy |

A boot-time root oneshot (`stryker-recover.service`, `After=NetworkManager.service`,
`ExecStart=/usr/lib/stryker/stryker-helper --recover`) is a cheap safety net for a crash
that outlives the app. It must use the same safe-mode checks and never touch a protected
phy.

### 4.6 Per-function interface assignment and channel leases

| Function | Interface type | TX? | Channel policy | Typical tools | Sharing constraints |
|---|---|---|---|---|---|
| Scan (active) | managed | yes (probe) | hop over allowed channels | `iw dev <if> scan` | Cannot run while capture is hopping on the same phy; time-slice |
| Scan (passive) | monitor | no | dwell per channel | `airodump-ng`, `iw dev <mon> set channel` | Same phy as capture; share monitor iface |
| Capture | monitor | no | fixed or hop | `airodump-ng`, `hcxdumptool`, `tcpdump`/`dumpcap` | Share with deauth/WPS only on the same fixed channel |
| Deauth | monitor | yes | fixed AP channel | `aireplay-ng --deauth`, `mdk4` | Same phy as capture if same channel; needs injection probe |
| WPS (raw) | monitor | yes | fixed AP channel | `reaver`, `wash`, `bully`, project Pixie engine | Same as deauth; reaver needs channel control/libnl; the Pixie engine must target only the isolated iface |
| WPS (managed) | managed | yes (EAPOL) | AP channel after association | `wpa_supplicant` + `wpa_cli wps_pin` | Cannot coexist with a monitor hop on the same phy |
| Injection probe | monitor | yes | lab AP channel | `aireplay-ng --test` | Exclusive; never against a protected/third-party AP |

The helper has a `ChannelArbiter`:

```
Lease { phy, freq, width, owner, kind }
request(function) -> lease:
  if function requires channel C:
     if current lease is C and compatible -> share
     else if no active capture or policy allows preemption -> switch, then grant
     else queue / return Busy
  if function is hopping capture:
     grant only if no fixed TX lease; pause during switches
```

On a single radio, deauth and WPS are serialized with capture hopping. On two adapters,
pin capture to adapter A and deauth/WPS to adapter B; the helper's lease manager enforces
it. Never silently switch the channel under a running deauth tool; either pause it or
return a conflict.

### 4.7 Safe mode: the internal adapter can never be an attack interface

Safe mode is enforced in the helper, not in the UI. Minimum predicate:

```text
eligible(adapter):
  adapter.enrolled
  and adapter.bus == usb                 # PCI/onboard/platform denied
  and not adapter.is_protected
  and adapter.fingerprint == enrolled.fingerprint
  and adapter.permanent_mac == enrolled.permanent_mac
  and adapter.caps.monitor
  and adapter.caps.set_wiphy_netns
  and adapter.rfkill.hard == false
  and host_default_route.iface != adapter.iface
  and host_has_other_connectivity

is_protected(phy):
  pci_parent(phy)                        # wlo1/rtw89 is PCI
  or driver(phy) in PROTECTED_DRIVERS    # explicit denylist
  or phy == phy_of(default_route_oif)
  or any iface on phy has a non-link-local IPv4/IPv6 address
  or nm_state(iface) in {connected, connecting}
  or iface_name == "wlo1"
  or not usb_parent(phy)                 # hwsim/virtual only with dev flag
```

Additional rules:

- `allow_virtual` is a dev-only flag/unit (`stryker-helper-dev`), never installed by the
  production package; it permits `mac80211_hwsim` adapters and labels them "simulated".
- The helper re-runs the predicate before `Preparing`, before `Starting`, and before each
  injection function. If the adapter became the default route or acquired a non-link-local
  address, abort. A bare IPv6 link-local address is normal on an unmanaged Wi-Fi interface
  and is not treated as host connectivity.
- The helper never accepts an ifname, phy name, or netns path from the client. It accepts
  an `AdapterId` and a function/argv manifest; it resolves everything itself.
- After the move, the helper asserts the namespace contains only the expected attack phy
  (`iw dev` / `iw phy`). If any protected iface is visible, abort and clean up.
- The internal adapter row is read-only in the UI (driver, phy, connection), with a lock
  icon. There is no production `--allow-protected` toggle. A debug build can require an
  explicit flag, compiled out of release packages; even then, only read-only diagnostics
  for `phy0`, never injection.
- The host connectivity guard checks the default route and a real request before the
  session. If `wlo1` is down, or the only route is the target adapter, refuse: the
  requirement is explicitly to keep the host online.
- Deauth/WPS are gated by the global Destructive Mode, not a per-target modal; the helper
  still rejects broadcast deauth by default and enforces a bounded count.

### 4.8 Helper ↔ Tauri interaction

**Transport.** `pkexec /usr/lib/stryker/stryker-helper` with one JSON request on stdin and
JSONL events on stdout, exactly as ADR-007 describes. The helper path is root-owned, mode
`0755`; the request has a size limit; unknown fields are rejected. The helper writes one
response/event stream and exits. No listener, no D-Bus name, no network socket.

**Verbs and shapes.**

```json
{"verb":"netns.start","adapter_id":"sha256:…","channel":6,"width":"HT20"}
{"verb":"netns.exec","job":"01J…","tool":"/usr/bin/aireplay-ng",
 "args":["--deauth","3","-a","AA:BB:CC:DD:EE:FF","-c","11:22:33:44:55:66","mon0"],
 "caps":["NET_RAW"],"timeout_ms":60000}
{"verb":"netns.stop"}
{"verb":"netns.recover"}
{"verb":"net.managed","mode":"handback"}
{"verb":"net.mac","mac":"02:00:00:00:00:01"}
{"verb":"system.info"}
```

- `args` is `Vec<String>`, never a concatenated command. The helper canonicalises the tool
  path (realpath, must be under `/usr/bin` or `/usr/lib/stryker/content`), checks the
  allowlist, validates each argument against the tool's policy, and rejects NUL/shell
  metacharacters where the tool does not need them. A requested `cwd` is canonicalised
  and must be an existing directory owned by the invoking UID (or the session output
  directory).
- `caps` is a subset of `{NET_RAW, NET_ADMIN, NET_BIND_SERVICE}`; unknown caps are rejected.
  Prefer `NET_RAW` only. `NET_ADMIN` is granted only to allowlisted tools that cannot work
  otherwise; the audit line records it.
- `timeout_ms` is bounded; cancellation sends SIGINT to the process group, waits under the
  shared patience, then SIGKILL; the helper reaps.
- Output files are user-owned; the helper creates directories with the invoking UID/GID.
- Tool output is data: JSON-encode/escape each line; never evaluate it, parse it into a
  command, or feed it back into an argv.
- Audit JSONL: UID, verb, adapter fingerprint, tool, argv (secrets redacted), channel,
  BSSID, caps, exit code, duration. The app's Logs page can read its own audit file; the
  helper's file is root-readable.

**Authorization.** `pkexec` uses polkit; if no agent, the setup screen explains how to
install `hyprpolkitagent` (available in Omarchy `extra`) or offers the optional
passwordless sudo rule scoped to the helper path (ADR-007 says the owner authorized this).
The app never falls back to running the webview as root. The helper validates
`PKEXEC_UID`/`SUDO_UID` and refuses UID 0 as an invoking user (the owner can still run
diagnostics as root explicitly).

**No shell.** The helper never invokes `sh -c`, `bash`, `system()`, or a PATH lookup. Every
tool is an absolute path and a `Vec<String>`. Guards reject `airmon-ng check kill`,
`pkill wpa_supplicant`, `killall wpa_supplicant`, `rfkill unblock all`, and `iw reg set`
in product code and in allowlists.

**Why not a D-Bus daemon now.** A daemon gives low-latency per-function calls and can
supervise systemd units, but it is a new privileged listener and a new ADR. The pkexec
model is sufficient for one-shot `netns.start`/`exec`/`stop` calls and matches the
project's privilege model. Keep the helper logic in a library so a future daemon can reuse
it without changing the namespace invariants.

### 4.9 Multi-adapter selection and assignment

- Enumerate all phys; group by USB parent; show one row per adapter with wiphy count.
- Capability matrix per adapter: monitor, injection probe result, bands, channels,
  `set_wiphy_netns`, max vifs, interface combinations, driver/firmware.
- User assigns functions to adapters, or chooses "auto":
  - capture/scan prefer an adapter with monitor and a free hopping lease;
  - deauth/WPS prefer an adapter with a passing injection probe;
  - if only one adapter, serialize and show the channel lease queue;
  - if two, pin capture to A and injection to B when channels differ.
- v1 uses one namespace `stryker-attack` for the selected adapter. Multi-adapter uses
  `stryker-attack-<adapter-hash>` per adapter; the helper's lease manager coordinates
  BSSID/channel across namespaces. A shared namespace for multiple adapters is opt-in and
  weakens isolation between attack adapters.
- Hotplug: helper watches udev net events; an adapter used by a job disappearing marks the
  job failed; other jobs continue. Replug creates a new fingerprint; no automatic
  re-entry.

### 4.10 Optional stronger variant: user-namespace-owned namespace

If a tool genuinely needs `CAP_NET_ADMIN`, or the threat model includes a compromised
native tool rather than a buggy one, the namespace can be owned by a child user namespace:

1. Helper forks a launcher as the invoking UID; the launcher does
   `unshare(CLONE_NEWUSER | CLONE_NEWNET)`, maps `0 -> invoking UID`, brings `lo` up,
   drops `CAP_SYS_ADMIN`, and keeps `CAP_NET_ADMIN` + `CAP_NET_RAW`.
2. Helper (init userns root) moves the phy into the launcher's netns with
   `NL80211_CMD_SET_WIPHY_NETNS` / `iw phy ... set netns <pid>`.
3. Tools run as `uid 0` inside the userns (host sees the invoking UID), so root checks pass
   and host files stay user-owned.
4. `GENL_ADMIN_PERM` commands (`REQ_SET_REG`) fail with `-EPERM`; rfkill sysfs writes fail;
   `/dev/rfkill` is inaccessible to the mapped UID (and can be hidden with
   `PrivateDevices=yes` in a supervisor unit); host sysfs/USB unbind is denied by the UID
   mapping.

Trade-offs: user-namespace setup is kernel/systemd-sensitive, some tools behave differently
when `/sys` or `/dev` is filtered, and the helper must sequence the move after
`NETNS_READY` (do **not** move on `MainPID` alone; the launcher has a pid before it
unshares). `unshare -Urn` was verified on this host: inside, `uid=0` maps to host uid 1000,
only `lo` exists, `iw dev` is empty, and `ip link add dummy0 type dummy` works. Treat this
as a follow-up ADR and a test-gated hardening, not the v1 requirement.

When using this variant, the named-namespace persistence/recovery design changes: prefer
an anonymous netns owned by a long-lived supervisor (systemd `PrivateNetwork=yes` or a
holder process) so the kernel returns the phy on supervisor exit. The project baseline
remains the named namespace; this is a follow-up design, not a v1 requirement.

---

## 5. Development and test plan

### 5.1 Test tiers

| Tier | Environment | Privileges | What it proves |
|---|---|---|---|
| T0 unit | any | none | Fingerprint parsing, device-spec generation, protected predicate, lease conflicts, journal state machine, argv validation, netlink attr encoding |
| T1 netns plumbing | any Linux with `CONFIG_NET_NS` | root | `ip netns add/del`, `setns`, named-namespace lifetime, socket passing, pid cleanup, `netns.recover` with dummy interfaces |
| T2 hwsim | VM with `mac80211_hwsim` (or dedicated lab host) | root in VM | wiphy move, monitor/injection between simulated radios, capture/deauth/WPS tool plumbing, kill -9 recovery |
| T3 real adapter | isolated lab AP + spare USB adapter | root on test host | driver/firmware injection, channel/regulatory behavior, USB hotplug/power, real capture |
| T4 soak/fault | T2/T3 | root | 100× start/stop, SIGKILL, NM restart, suspend/resume, unplug, rfkill, reg change |

T2 is the default developer loop. T3 is manual/opt-in (`STRYKER_TEST_ADAPTER=<serial>`) and
must never target production or third-party networks.

### 5.2 Hwsim lab

Use a VM to avoid adding virtual radios to the host init netns (the module creates
`wlanN`/`hwsim#` in the host and NM may briefly see them). In the VM:

```sh
modprobe mac80211_hwsim radios=4
# optional: channels=2, mlo=1, regtest=... for specific tests

# AP on phy0/wlan0, channel 6, WPA2, WPS enabled (hostapd lab config)
# station on phy2/wlan2 associating to the AP (for deauth tests)
# attack adapter = phy1/wlan1

ip netns add stryker-attack
ip netns exec stryker-attack ip link set lo up
ip link set wlan1 down
iw phy phy1 set netns name stryker-attack
ip netns exec stryker-attack iw dev
# expect only phy1/wlan1

ip netns exec stryker-attack ip link set wlan1 down
ip netns exec stryker-attack iw dev wlan1 set type monitor
ip netns exec stryker-attack ip link set wlan1 up
ip netns exec stryker-attack iw dev wlan1 set channel 6
ip netns exec stryker-attack iw dev wlan1 set monitor control

ip netns exec stryker-attack aireplay-ng --test wlan1
ip netns exec stryker-attack aireplay-ng --deauth 3 -a <AP-BSSID> wlan1
ip netns exec stryker-attack wash -i wlan1
ip netns exec stryker-attack reaver -i wlan1 -b <AP-BSSID> -c 6 -vv
```

Use `hwsim#` (often `hwsim0`) in the host/VM as an oracle: it sees all simulated frames
regardless of channel [R1]. Capture there and assert that the deauth/WPS frames were
actually emitted, not just that the tool exited 0.

Hwsim limits to record in test results: no regulatory enforcement, no rfkill, no USB, no
firmware, injection is simulated. Passing T2 does not prove a physical adapter injects.

The current `scripts/dev-hwsim.sh` only loads `radios=2` and prints `iw dev`; its `stop`
unloads the module. Before using it as the isolation test, extend it to create
`stryker-attack`, move one radio (`iw phy <phy> set netns name stryker-attack`), configure
monitor/channel, and on `stop` kill pids, move the phy back, delete the namespace, and only
then `modprobe -r`. Document that this adds virtual radios to the host init netns and NM
may see them; a VM is safer for daily development.

### 5.3 Real-adapter lab

- Use a dedicated AP/router with a known BSSID, WPS enabled, and no production clients; or
  a phone hotspot with a test client.
- Verify `iw phy <phy> info | grep -E 'monitor|set_wiphy_netns'`.
- `aireplay-ng --test <if>` must pass before deauth/WPS is offered.
- Capture with `airodump-ng`/`hcxdumptool` and verify radiotap/channel/BSSID in the pcap.
- Deauth a test client only; verify PMF behavior; never broadcast deauth.
- WPS: `wash` sees the AP; `reaver`/`wpa_cli wps_pin` runs against the lab AP only.
- Unplug the adapter mid-capture; assert job failure and clean host.
- Toggle `rfkill` for the external phy only; assert `wlo1` stays connected.
- Change the lab AP's country IE / channel; assert channel validation and reg watchdog.
- Suspend/resume; assert the adapter is not left in a namespace and `wlo1` recovers.

### 5.4 Host-connectivity invariance tests

Run these before, during, and after every T2/T3 test:

```sh
# Baseline
nmcli -t -f DEVICE,STATE,CONNECTION device status | grep '^wlo1:'
ip route get 1.1.1.1
iw dev wlo1 link
ping -I wlo1 -c 5 1.1.1.1

# During the session: continuous probe in the background
ping -I wlo1 -i 0.2 -c 300 1.1.1.1 > /tmp/wlo1.ping &
for i in $(seq 1 60); do iw dev wlo1 link | grep -E 'Connected to|SSID'; sleep 1; done

# After
ip netns list | grep -i stryker && fail
systemctl list-units 'stryker-*' --all
iw dev | grep -A3 phy1
ip link show wlan1
nmcli -t -f DEVICE,STATE device status
```

Assertions:

- `ping` loss 0% (allow the host's normal Wi-Fi jitter; fail on any gap > 1 s).
- BSSID and channel of `wlo1` unchanged at start/end.
- default route still via `wlo1` (or the original non-target interface).
- `nmcli` reports `wlo1` connected; no attack interface appears in NM during the session.
- Inside the namespace:
  - `iw dev` lists only the attack phy;
  - `iw phy` does not list `phy0`;
  - `ip link` has no `wlo1`;
  - `ping 1.1.1.1` fails (no route) unless a deliberate test network is configured;
  - `rfkill`/`/dev/rfkill` is inaccessible to the tool;
  - `iw reg set XX` fails or is unavailable in the stronger variant.
- After cleanup: no `stryker-attack` namespace; the adapter is back in the host, type
  managed (or the captured original), with the expected permanent MAC; pcap is valid and
  owned by the invoking UID; no root-owned capture files.

### 5.5 Fault injection

| Fault | Method | Expected |
|---|---|---|
| Helper SIGKILL during start | `kill -9 $(pidof stryker-helper)` | Named ns/journal remain; next `netns.recover` restores; `wlo1` unaffected |
| Helper SIGKILL during exec | kill helper process | Tool may continue; app cancels job; `netns.stop/recover` kills pids and restores |
| Tool crash | `kill -9 <aireplay-ng>` | Job marked failed; namespace/phy intact; `netns.stop` restores |
| Tool ignores SIGTERM | test tool | SIGKILL after timeout; pids killed; kernel return |
| NM restart | `systemctl restart NetworkManager` | `wlo1` reconnects; attack phy still hidden; recover still works |
| NM auto-connect on return | pre-create a profile for the adapter | persistent `[device] managed=0` prevents auto-connect; handback explicit |
| USB unplug | physically remove | job fails; no phy to restore; `wlo1` unaffected; replug new fingerprint |
| rfkill target | `rfkill block <ext-id>` | helper aborts or unblocks only target; `wlo1` stays |
| rfkill all | `rfkill block wifi` | host Wi-Fi dies (user action); app does **not** auto-unblock; abort and warn |
| reg change | `iw reg set` in a VM; or AP country IE | helper sees `NL80211_CMD_REG_CHANGE`; aborts; logs; no silent retune |
| Suspend/resume | `systemctl suspend` | adapter reset; job aborts; `wlo1` reconnects; no orphan ns |
| 100 cycles | script start/stop | no leaked phys, namespaces, pids, sockets, or pcap fds |

### 5.6 CI

- T0/T1 run on a normal CI runner with rootless userns (if enabled) or a privileged
  container; test `unshare -Urn` and named-namespace lifetime with dummy interfaces.
- T2 needs a kernel with `CONFIG_MAC80211_HWSIM=m` and root; GitHub-hosted runners usually
  lack the module/privileges. Use a self-hosted Arch runner or a QEMU VM job
  (`virtme-ng` is a good fit). Mark hwsim tests `#[ignore]` unless `STRYKER_HWSIM=1`.
- T3 is not CI; it is a documented manual checklist with the adapter serial and lab AP
  BSSID recorded.
- The test harness must not modify host NM/rfkill. In a VM it is free to do so; on a
  developer host, use a throwaway namespace and cleanup in a `trap`.

### 5.7 Simulated adapter for UI development

Two safe options:

1. **hwsim backend in a VM**: run the helper in the VM, expose its JSON stdin/stdout over a
   Unix socket/SSH tunnel, run the Tauri UI on the host against it. The UI sees a
   "simulated" adapter; all calls are real against hwsim.
2. **Fake backend in the helper**: a `dev` build with an `AdapterBackend` trait that
   synthesizes adapter info and runs tools against hwsim. This is for UI-only work; it must
   be compiled out of release packages and must never be able to mark a PCI phy eligible.

A `veth` pair is acceptable for testing the helper's namespace plumbing and cleanup, but
not for any 802.11 function.

---

## 6. Rust implementation notes

Versions observed Dec 2026; pin exact versions because the netlink crates are at 1.0-rc.

| Crate | Use | Notes |
|---|---|---|
| `nix` 0.32 (`sched`, `mount`, `fs`, `user`) | `setns`, `unshare` (optional variant), `if_nametoindex`, `open`/`fstat` | `CloneFlags::CLONE_NEWNET`; `setns` requires CAP_SYS_ADMIN in target userns |
| `caps` 0.5 | drop/raise capabilities | Keep only requested ambient caps; `PR_CAP_AMBIENT_RAISE`; `PR_SET_NO_NEW_PRIVS` |
| `libc` | `prctl`, `pidfd_open`, `SO_PEERCRED`, `SCM_RIGHTS` | Keep unsafe in a small module |
| `rtnetlink` 1.0.0-rc1 + `netlink-packet-route` 1.0.0-rc2 | link/addr/route inside the namespace; `lo` up; dummy/veth tests | The link builder (`handle.link().set(...)`) has `setns_by_pid`/`setns_by_fd`, but **do not** use it for Wi-Fi: wireless netdevs are namespace-local/immutable; it returns `EINVAL` |
| `neli` 0.7 | generic netlink for nl80211 | Resolve the `nl80211` family; `SetWiphyNetns`, `SetInterface`, `SetChannel`, `TriggerScan`; subscribe to the `regulatory` multicast group |
| `netlink-packet-nl80211` 1.0.0-rc1 | nl80211 command/attribute types | Has `SetWiphyNetns`/`ReqSetReg`, but `NL80211_ATTR_NETNS_FD` (219) is commented out; add a raw `Nlattr` 219 or use `NL80211_ATTR_PID` (82) |
| `netlink-sys` | raw netlink sockets | Fallback for attrs not covered by the typed crate |
| `zbus` 6 | optional: NM `SetManaged`, polkit checks | Not required for the pkexec helper; the backend already has `zbus` for BlueZ |
| `tokio` | backend runtime; helper JSON streaming | `tokio::process::Command::process_group(0)` for tool groups; `pidfd` for race-free exit |
| `udev` 0.9 | adapter enumeration/hotplug monitor | Or parse sysfs/`uevent` with `std::fs` to avoid a dependency; udev is convenient for `ID_PATH`/`ID_SERIAL` |
| `serde`, `serde_json`, `toml`, `uuid`, `tracing`, `thiserror` | journal, request/response, audit, IDs | Atomic journal: temp file + `fsync` + rename + dir `fsync` |
| `pcap-file` / `pcap` | test validation of captures | Not needed in production if tools write pcapng |
| `pnet` | crafting a deauth frame for a synthetic test | Optional; prefer real tools |

Concrete netlink details:

- `SET_WIPHY_NETNS`: `NL80211_ATTR_WIPHY` + `NL80211_ATTR_PID` (82) or
  `NL80211_ATTR_NETNS_FD` (219); requires `CAP_NET_ADMIN` in source and (current kernels)
  target netns [R8]. The helper can use `iw` for v1 and move to typed netlink later.
- `SET_INTERFACE`: `NL80211_ATTR_IFINDEX` + `NL80211_ATTR_IFTYPE` =
  `NL80211_IFTYPE_MONITOR`.
- `SET_CHANNEL`: `NL80211_ATTR_IFINDEX`/`WIPHY` + `NL80211_ATTR_WIPHY_FREQ` +
  width/center attrs; validate with `GET_WIPHY` channels and `GET_REG`.
- `TRIGGER_SCAN`: needs `NL80211_FLAG_NEED_WDEV_UP`; scan on a managed vif, not a monitor
  vif if you want active probing.
- `REQ_SET_REG`: never call from a tool; do not expose it in the allowlist.

Helper/backend protocol:

- The existing runner contract (`job`, `started`, `stdout`, `stderr`, `exit`) can be
  emitted by the helper as JSONL; the backend maps it to `Job` events.
- `netns.exec` should set the child in its own process group and forward signals; the
  backend cancels by job ID.
- Output files: helper creates the directory with the invoking UID/GID; tools create the
  files as the invoking UID. A helper integration test must assert no root-owned capture
  files (project pitfall).
- Audit JSONL: UID, verb, adapter fingerprint, tool, args (redacted), caps, target,
  channel, exit code. The app's own log is user-readable; the helper's audit can be
  root-readable.
- Never build a shell string. Every tool is an absolute path and a `Vec<String>`.
  Validate targets/formats; reject `;`, `|`, backticks, and newlines where the tool does
  not need them.

Tauri specifics:

- Tauri v2 custom commands only; no `tauri-plugin-shell` for privileged operations; no
  remote content in the webview; scoped file opener for pcap.
- `pkexec` invocation is initiated by the Rust backend, not the frontend; the frontend
  receives typed job events.
- If the helper is unavailable or no polkit agent is installed, show setup instructions;
  never fall back to `sudo` from the webview.

---

## 7. Command cookbook

Assume `phy1`/`wlan1` are an **external, enrolled** adapter. Replace them with values from
`iw dev`/`iw phy`; never run these against `phy0`/`wlo1`.

### 7.1 Enumerate and verify

```sh
iw dev
iw phy
iw phy phy1 info | grep -E 'Wiphy|monitor|set_wiphy_netns|valid interface combinations' -A8
readlink -f /sys/class/net/wlan1/phy80211      # -> .../ieee80211/phy1
readlink -f /sys/class/net/wlan1/device        # USB interface path
udevadm info --query=property --path=/sys/class/net/wlan1 | grep -E 'ID_PATH|ID_NET_DRIVER|ID_SERIAL|ID_NET_NAME'
ethtool -i wlan1
rfkill -J | jq '.rfkilldevices[] | select(.device=="phy1")'
iw reg get
```

### 7.2 Prepare and isolate (debug, named netns)

```sh
# Snapshot
nmcli -f GENERAL.STATE,GENERAL.REASON device show wlan1
iw dev wlan1 info
iw dev wlan1 link

# Target-only rfkill check (replace ID with the phy1 rfkill index)
rfkill list
rfkill unblock <phy1-rfkill-id>        # only if soft-blocked; hard block aborts

# NetworkManager unmanage (runtime)
nmcli device set wlan1 managed no

# All interfaces of the wiphy down (repeat for every iface under phy1)
ip link set wlan1 down

# Named netns
ip netns add stryker-attack
ip netns exec stryker-attack ip link set lo up
iw phy phy1 set netns name stryker-attack

# Verify host no longer sees phy1, namespace does
iw dev
ip netns exec stryker-attack iw dev
```

### 7.3 Run tools in the namespace

```sh
ip netns exec stryker-attack ip link set wlan1 down
ip netns exec stryker-attack iw dev wlan1 set type monitor
ip netns exec stryker-attack ip link set wlan1 up
ip netns exec stryker-attack iw dev wlan1 set channel 6
ip netns exec stryker-attack iw dev wlan1 set monitor control

# Capture
ip netns exec stryker-attack airodump-ng --write /var/lib/stryker/cap \
  --output-format pcapng wlan1
# or: ip netns exec stryker-attack hcxdumptool -i wlan1 -o /var/lib/stryker/dump.pcapng

# Injection test, then deauth (lab AP only)
ip netns exec stryker-attack aireplay-ng --test wlan1
ip netns exec stryker-attack aireplay-ng --deauth 3 -a <BSSID> -c <CLIENT> wlan1

# WPS (lab AP only)
ip netns exec stryker-attack wash -i wlan1
ip netns exec stryker-attack reaver -i wlan1 -b <BSSID> -c 6 -vv
```

### 7.4 Restore

```sh
ip netns exec stryker-attack ip link set wlan1 down
ip netns exec stryker-attack iw dev wlan1 set type managed
ip netns exec stryker-attack iw phy phy1 set netns 1     # return to init netns
ip netns del stryker-attack

# Host side
ip link set wlan1 down
ip link set dev wlan1 address <permanent-mac>         # if changed
ip link set wlan1 up
iw dev wlan1 set power_save on
# Restore prior NM state (journal); explicit handback if it was unmanaged:
# nmcli device set wlan1 managed yes
```

If `ip netns del` complains, kill the pids first (the man page documents that physical
devices return only after the last process exits) [R13]:

```sh
ip netns pids stryker-attack | xargs -r kill
ip netns del stryker-attack
```

### 7.5 User-namespace smoke test (no Wi-Fi, no host change)

```sh
unshare -Urn sh -c 'id; cat /proc/self/uid_map; ip link; iw dev'
# Expect uid=0, "0 1000 1", only lo, no wireless phys.

unshare -Urn sh -c 'ip link add dummy0 type dummy; ip link set dummy0 up; ip link'
# Expect dummy0 inside; it disappears when the shell exits.
```

### 7.6 hwsim lab

```sh
modprobe mac80211_hwsim radios=4
ip netns add stryker-attack
ip netns exec stryker-attack ip link set lo up
ip link set wlan1 down
iw phy phy1 set netns name stryker-attack
ip netns exec stryker-attack iw dev
ip netns exec stryker-attack ip link set wlan1 down
ip netns exec stryker-attack iw dev wlan1 set type monitor
ip netns exec stryker-attack ip link set wlan1 up
ip netns exec stryker-attack iw dev wlan1 set channel 6
ip netns exec stryker-attack aireplay-ng --test wlan1
# host/VM oracle:
ip link | grep hwsim
tcpdump -i hwsim0 -w /tmp/hwsim.pcap       # if tcpdump/tshark installed
```

Run hwsim in a VM if you do not want virtual radios in the host NM's view. On this host
the module is present but no external adapter is attached; do not load it on the working
laptop just to try commands.

---

## 8. Open questions and decisions

1. **Namespace naming.** v1 `stryker-attack`; multi-adapter suffix per fingerprint. Confirm
   the `netns` module's public name and recovery journal schema.
2. **`NET_ADMIN` tool matrix.** Confirm each tool's actual syscalls: channel hopping and
   scan almost certainly need `NET_ADMIN`; `aireplay-ng` may work with `NET_RAW` after the
   helper sets the channel. Build the allowlist from the measured matrix, not from
   assumptions. Document the residual global-regdomain risk and prefer §4.10 if it is not
   acceptable.
3. **Helper transport.** Keep `pkexec` one-shot for v1 (ADR-007). If per-call latency or
   supervision becomes a problem, evaluate a D-Bus/systemd design as a new ADR; do not
   mix both.
4. **Persistent NM isolation.** Install `[device] managed=0` by permanent MAC at
   enrollment, or runtime-only? Persistent is safer for crash recovery; runtime-only is
   less invasive. Recommended: persistent for enrolled adapters with explicit handback.
5. **Boot recovery.** Add `stryker-recover.service` or rely on app-start `netns.recover`.
   A boot oneshot is cheap but must be safe-mode checked.
6. **Injection probe.** Require a passing `aireplay-ng --test` on a lab AP before
   deauth/WPS; store per fingerprint/firmware. Never probe third-party APs.
7. **WPS scope.** Raw reaver/bully and managed `wpa_supplicant` WPS are separate function
   kinds. Reaver must be built with libnl3 or the helper sets the channel; verify.
8. **Driver allowlist.** Start with in-tree mac80211 USB drivers; out-of-tree DKMS is
   "experimental" until T3. Fullmac/cfg80211-only drivers without `set_wiphy_netns` are
   unsupported unless VM passthrough.
9. **USB power policy.** Restore exact prior `power/control` and `power_save`; test the
   adapter's monitor stability.
10. **Stronger userns variant.** Decide whether the threat model requires it after the
    baseline T2/T3 tests; it is a separate ADR, not a v1 requirement.

---

## 9. References

Line numbers in kernel sources move; function names are the stable citation.

- [R1] Linux kernel, `mac80211_hwsim` documentation:
  <https://docs.kernel.org/networking/mac80211_hwsim/mac80211_hwsim.html>
- [R2] Linux kernel, "How to use packet injection with mac80211":
  <https://docs.kernel.org/networking/mac80211-injection.html>
- [R3] Linux Wireless, "Wireless Modes" (monitor best-effort, mac80211 injection):
  <https://wireless.docs.kernel.org/en/latest/en/users/documentation/modes.html>
- [R4] Linux kernel, "Linux wireless regulatory documentation":
  <https://docs.kernel.org/networking/regulatory.html>
- [R5] Linux kernel, "rfkill - RF kill switch support":
  <https://docs.kernel.org/driver-api/rfkill.html>
- [R6] Linux kernel UAPI, `include/uapi/linux/nl80211.h` (SET_WIPHY_NETNS, PID, NETNS_FD,
  REQ_SET_REG): <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/nl80211.h?id=v6.12>
- [R7] `net/wireless/core.c` (`cfg80211_switch_netns`,
  `cfg80211_switch_wdev_netns`, `cfg80211_pernet_exit`, `wiphy_net_set`). 6.12 uses
  `netns_local`; current kernels use `netns_immutable` and a forced exit path:
  <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/wireless/core.c?id=v6.12>,
  <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/wireless/core.c>
- [R8] `net/wireless/nl80211.c` (`nl80211_wiphy_netns`, per-net dumps,
  command permission flags, `nl80211_set_reg`). 6.12 has no target-netns capability
  check; current kernels add it:
  <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/wireless/nl80211.c?id=v6.12>,
  <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/wireless/nl80211.c>
- [R9] `net/core/dev.c` (`dev_change_net_namespace`, namespace-local/immutable check):
  <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/core/dev.c?id=v6.12>,
  <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/core/dev.c>
- [R10] `net/mac80211/main.c` (`WIPHY_FLAG_NETNS_OK` for mac80211 drivers):
  <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/mac80211/main.c?id=v6.12>
- [R11] `net/rfkill/core.c` (global rfkill class, `capable(CAP_NET_ADMIN)` sysfs writes):
  <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/rfkill/core.c?id=v6.12>
- [R12] `net/netlink/genetlink.c` (`GENL_ADMIN_PERM` vs `GENL_UNS_ADMIN_PERM`) and
  `net/netlink/af_netlink.c` (`netlink_capable` = init userns):
  <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netlink/genetlink.c?id=v6.12>,
  <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netlink/af_netlink.c?id=v6.12>
- [R13] `ip-netns(8)` (named namespace lifetime, physical device return):
  <https://man7.org/linux/man-pages/man8/ip-netns.8.html>
- [R14] `network_namespaces(7)` (device belongs to one ns; return to init ns; abstract
  Unix sockets are per-netns):
  <https://man7.org/linux/man-pages/man7/network_namespaces.7.html>
- [R15] `setns(2)` (CAP_SYS_ADMIN in target user namespace):
  <https://man7.org/linux/man-pages/man2/setns.2.html>
- [R16] `unshare(1)` (`--user`, `--net`, `--map-root-user`):
  <https://man7.org/linux/man-pages/man1/unshare.1.html>
- [R17] `systemd.exec(5)` (`NetworkNamespacePath`, `PrivateNetwork`, `JoinsNamespaceOf`,
  `RestrictNamespaces`, `PrivateUsers`, `ProtectKernelTunables`, `PrivateDevices`,
  `AmbientCapabilities`): <https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html>
- [R18] `systemd.link(5)` (`Path=` matches `ID_PATH`, `Name=`):
  <https://www.freedesktop.org/software/systemd/man/latest/systemd.link.html>
- [R19] `systemd.unit(5)` (`BindsTo=`, `PartOf=`, `JoinsNamespaceOf=`):
  <https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html>
- [R20] NetworkManager.conf(5) (`unmanaged-devices` strictly unmanaged vs
  `device*.managed` overridable; device spec `mac:` = permanent MAC):
  <https://networkmanager.dev/docs/api/latest/NetworkManager.conf.html>
- [R21] NetworkManager(8), udev properties (`NM_UNMANAGED`):
  <https://networkmanager.dev/docs/api/latest/NetworkManager.html>
- [R22] `iw(8)` and local `iw help` (monitor flags, `set channel`, `interface add`,
  `phy ... set netns {pid|name}`):
  <https://man.archlinux.org/man/iw.8.en>
- [R23] `aireplay-ng(8)` (`--test`, `--deauth`):
  <https://man.archlinux.org/man/aireplay-ng.8.en>
- [R24] hcxdumptool README (pcapng, WPA attacks, scope):
  <https://github.com/ZerBea/hcxdumptool>
- [R25] reaver-wps-fork-t6x README (WPS, libnl3 channel-switching caveat):
  <https://github.com/t6x/reaver-wps-fork-t6x>
- [R26] `rtnetlink` crate:
  <https://docs.rs/rtnetlink/latest/rtnetlink/>
- [R27] `netlink-packet-route` crate:
  <https://docs.rs/netlink-packet-route/latest/netlink_packet_route/>
- [R28] `neli` crate (generic netlink):
  <https://docs.rs/neli/latest/neli/>
- [R29] `netlink-packet-nl80211` crate:
  <https://docs.rs/netlink-packet-nl80211/latest/netlink_packet_nl80211/>
- [R30] `nix` crate (`sched::unshare`, `sched::setns`):
  <https://docs.rs/nix/latest/nix/sched/>
- [R31] `caps` crate:
  <https://docs.rs/caps/latest/caps/>
- [R32] `zbus` crate:
  <https://docs.rs/zbus/latest/zbus/>
- [R33] Tauri v2 capabilities:
  <https://v2.tauri.app/security/capabilities/>
- [R34] polkit reference (authorization API):
  <https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html>
- [R35] Linux kernel USB power management (`power/control`, autosuspend):
  <https://docs.kernel.org/driver-api/usb/power-management.html>
- [R36] `wpa_supplicant(8)` and `wpa_cli(8)` (private control interface):
  <https://man.archlinux.org/man/wpa_supplicant.8.en>,
  <https://man.archlinux.org/man/wpa_cli.8.en>

### Local observations used in this note

- `iw phy phy0 info` on this host advertises `set_wiphy_netns`, `monitor`, and
  `valid interface combinations: ... total <= 2, #channels <= 1`; `iw reg get` shows a
  single global country `PT`.
- `udevadm info /sys/class/net/wlo1` shows `ID_PATH=pci-0000:02:00.0` and
  `ID_NET_DRIVER=rtw89_8852be` (the internal adapter is unambiguously PCI).
- `modinfo -p mac80211_hwsim` shows `radios`, `channels`, `regtest`, `mlo`,
  `support_p2p_device`, `multi_radio`, `paged_rx`, `rctbl`.
- `unshare -Urn` succeeds; inside, `uid=0` maps `0 1000 1`, only `lo` exists,
  `iw dev` is empty, and `ip link add dummy0 type dummy` works. This is the optional
  userns variant's isolation primitive working on this kernel.
- No external USB Wi-Fi adapter was attached; no `hcxdumptool`, `reaver`, `wash`, `mdk4`,
  or `tcpdump` is installed. `bettercap` and `wpa_supplicant` are present. No polkit
  authentication agent package is installed (`hyprpolkitagent` is available in `extra`).
