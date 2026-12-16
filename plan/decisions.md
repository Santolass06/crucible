# Architecture decisions

## ADR-001 — Tauri 2 + React/TypeScript + Rust

Status: accepted.

The upstream UI is Material 3 with 141 Android layouts. React + CSS ports that
visual language faster and more faithfully than QML or Qt Widgets. `xterm.js`
gives a mature terminal; Leaflet gives the GeoMac map; Tauri keeps the bundle
small and the backend native. Qt was rejected because `qmltermwidget` is
GPL-2.0-only and cannot be combined with the upstream GPL-3.0 work without a
Qt Widgets detour.

## ADR-002 — Native tools, no chroot or VM

Status: accepted.

The Android app needs a Debian arm64 chroot or an arm64 QEMU/UML guest because
Android is not the target userspace. On Arch x86_64 the tools are native
packages or static binaries. Keeping a guest would duplicate every tool, slow
startup, and break hardware access. The chroot/VM code is not ported.

## ADR-003 — Attack adapter isolation in a network namespace

Status: accepted; design detail in `research/upstream/network-isolation.md`.

By default the internal interface stays managed by NetworkManager and keeps the
default route. The external adapter's **whole wiphy** is moved into a dedicated
network namespace (`iw phy <phy> set netns name crucible-attack`); per-netdev
moves are invalid for cfg80211. If there is no external adapter, the user may
opt into **Shared adapter** mode: a static/transient monitor/injection probe
decides which actions are shown, the UI warns that connectivity may drop, and
the primary interface is restored. Shared mode is not called isolated. Monitor mode, capture, deauth, and WPS run inside that
namespace. rfkill is targeted to the attack wiphy; regulatory domain changes are
watched and restored. Tools that kill `wpa_supplicant`, `NetworkManager`, or
`dhcpcd` by name are not used or are patched to target only the isolated
interface. Cleanup restores type/MAC/rfkill/regulatory state, managed mode, and
proves the internal link is still up.

## ADR-004 — BLE and WhisperPair via BlueZ

Status: accepted; design detail in `research/upstream/whisperpair.md`.

Use BlueZ over D-Bus through `bluer` (Sprint 11) and keep a `GattTransport`
trait for testability. The default is passive scan plus firmware evidence; one
public-key KBP probe requires Intrusive or Destructive; bonding, passkey
exchange and one account-key write require Destructive and a single named BLE
lab target, not a per-device consent dialog. The app does not store or
exfiltrate account keys and does not upload audio. Sprint 11 proved the lab
chain against the loopback simulator; Sprint 12 adds the scoped real BlueZ
pairing agent, HFP AG diagnostics/capture and privacy levels A/B/C while
account and session keys remain never persisted at every level (B/C encrypt
local recordings at rest with a separate recording key; C adds explicit
user-endpoint HTTPS upload). Physical accessory/headset verification remains
an owner hardware test.

## ADR-005 — Safe, intrusive, destructive modes

Status: accepted.

Content lives in `content/cve-pack/` with variants tagged `safe`, `intrusive`,
or `destructive`. Web checks are Nuclei templates where possible; custom checks
are Python or Rust with a local fixture. The global Safety Mode selects which
variants run; see `plan/destructive-mode.md`. The app does not ship blind RCE
payloads, persistence, or credential exfiltration.

## ADR-006 — No VNC

Status: accepted.

The host is already a desktop. A second XFCE session adds dependencies and
attack surface without solving a user problem.

## ADR-007 — Root helper with argv allowlist

Status: accepted.

`crucible-helper` is root-owned and invoked by `pkexec`. It accepts a JSON
request, validates a verb, a tool path, and an argv array, then either runs the
tool as the invoking UID with ambient `NET_RAW`/`NET_ADMIN`/`NET_BIND_SERVICE`
or performs a narrow root-only action. It never runs a shell. The owner allowed
passwordless sudo; an optional sudoers rule removes repeated prompts while
keeping the same validation boundary.

## ADR-008 — No `useEffect` in React product code

Status: accepted.

Side effects live in stores, event handlers, or Rust. The single exception file
is `src/platform/effects.ts`, used only for third-party DOM integration. ESLint
fails any other `useEffect` call.

## ADR-009 — English content, Portuguese conversation

Status: accepted.

Code, UI, docs, commits, and CVE content are English. Chat with the owner is
Portuguese.

## ADR-010 — One global Terms gate, no per-action consent

Status: accepted.

`TERMS.md` is shown at first run and accepted once. It states that the app is for
owned or authorized devices, that Lab and Destructive modes can disrupt equipment, and that
the user is responsible for the outcome. The acceptance is stored as a version.
There is no per-target or per-check consent modal.

## ADR-011 — Safety Mode is a global setting

Status: accepted.

A single three-way selector (`safe`, `intrusive`, `destructive`) unlocks the
sharper variants of the normal app's CVE content. It is one selector, not two
switches. It does not gate the lab, the raw `msfconsole`, user-installed MSF
modules, or other external tools; the UI label says “Safety Mode — normal app”.
The lab is a separate isolated surface and is always available. It is off by
default, shows a persistent badge, and writes to the audit log. The setting does
not authorize illegal use; it only exposes the tool's sharper edges. Lowering
the mode cancels normal-app jobs above it and restores network state; it does
not touch lab targets. In `safe` mode, an entry with no `safe` variant is hidden,
not rendered disabled.

## ADR-012 — RCE proof, not a custom RCE console

Status: accepted.

A CVE variant may prove remote code execution by running one fixed, harmless,
allowlisted command (`id`, `whoami`, `uname -a`, or a unique marker) and closing
the connection. It never accepts arbitrary commands, opens a reverse shell,
writes files, or persists. Interactive exploitation is available through the
Metasploit console module, which is a separate general-purpose tool, or through
local lab targets with intentionally vulnerable services. The app does not
build its own remote-command channel against real devices. Interactive shells
are confined to the local lab.

## ADR-013 — Local lab with full exploits and code walkthroughs

Status: accepted.

`content/lab/` holds intentionally vulnerable targets, full annotated exploits,
and patch/detection walkthroughs. Tier 1/Tier 2 labs run in disposable rootless
Podman containers on an internal network with no route to the host LAN or the
internet. Destructive and DoS exercises, arbitrary commands and persistence
demos are allowed **inside the disposable target**. Persistence is reverted by
reset or snapshot; nothing touches the host. By default the lab runner refuses public IPs,
host interfaces, host mounts, the Docker socket, privileged containers, and any
target not in the current lab network. A local advanced lab may opt into host
access with a global switch and a host-integrated label; imported packages need
`requires_advanced` and explicit package trust. Reset removes containers, networks,
volumes, persistence markers, and ports. Windows, Metasploitable and OpenWrt
labs use an optional, user-installed QEMU/libvirt backend with user-supplied
ISOs and host-only networking; QEMU is never the app's tool execution engine.
Proprietary images are not redistributed. The catalog shows a lab whose runtime
is missing but installable, with the requirement and an install link; it hides a
lab the hardware cannot run (wrong architecture without binfmt, insufficient
RAM). See `plan/lab.md` and `research/upstream/lab-cves.md`.

## ADR-014 — Metasploit is a standard tool, not a custom RCE console

Status: accepted.

Normal use exposes the installed `msfconsole` as-is, plus Crucible-style
defaults: a curated preset file, a live module browser, `msfvenom`, payload
history, sessions, and explicit installation of user modules. We do not block
modules; the user chooses what to run. Once a user module is installed, the app
does not filter or control it. The lab profile adds guided exercises, disposable
targets, walkthroughs, reset, and a target guard that keeps the lab inside its
own network. The distinction is about our code, not the user's tool: Crucible
does not implement its own remote-command channel, and the lab is the teaching
surface. Both profiles run the installed framework with fixed argv.

## ADR-020 — Reuse Urban Hack Sentinel contracts, not its engine

Status: accepted.

Adopt the default-deny authorize gateway, probe-backed capability report,
persisted job model with one terminal event, dual-hash evidence bundle,
retention only for logs/full evidence, tool integrity manifest, executable-only
content registry, dry-run plan, per-adapter radio lock, local-only wardriving,
passive Fast Pair lookup and teaching result card. Reject the chroot stack,
in-process plugin manager, MSF RPC wrapper, HID/account-key code, attack-all
fan-out, speculative detectors, MQTT/CoAP fuzzing and uploads. See
`plan/urban-reuse.md`.

## ADR-019 — Five-destination UI and Graphite Ledger visual system

Status: accepted.

Top-level navigation is Home, Projects, Lab, Toolbox, Settings; project context
is persistent and Scratch is implicit. The command palette is the universal
shortcut. The visual system is Graphite Ledger dark + Alumina light + Signal
Room telemetry, with steel blue for interaction and copper for brand only.
Learning uses Overview/Guide/Workbench/Review tabs. See `plan/ui.md` and
`plan/learning-design.md`.

## ADR-018 — Projects, searchable evidence and teaching exports

Status: accepted.

Projects are first-class. A relational SQLite schema holds projects, targets,
runs, findings, evidence, lab sessions and reports; FTS5 makes the work
searchable. A project can be exported as a normal archive or as a read-only
teaching review bundle (HTML + JSON) for a teacher/mentor. The review bundle
contains no executable lab content, redacts by default, and includes full
evidence only when explicitly chosen. Nothing is uploaded.

## ADR-017 — Concept-first lab catalog, curated launch

Status: accepted.

The lab is organized by concept and track, not by CVE count. Each lab declares
`track`, `tier`, `concept`, prerequisites, time, destructive flag and optional
CVE. The launch catalog is 28 labs (8 CVE Tier 1, 12 CVE Tier 2, 8 concept web); a
120-concept backlog plus 10 targets and 14 recipes is metadata only. Quality
gates (vulnerable/patched, reset, isolation, license, walkthrough, two clean
runs) are mandatory. SEED Labs is CC BY-NC-SA 4.0 and is a link/reference only;
concepts are recreated with original content. See `plan/lab-catalog.md`.

## ADR-016 — Lab packages are signed, validated, and sandboxed

Status: accepted.

A lab can be exported as `.crucible`, a zip container with a manifest, target
definition, attacker container, walkthrough, patch/detection notes, checksums and
an optional Ed25519 signature. Import validates the archive and manifest, refuses
host mounts, Docker socket, privileged containers, host networking, external
targets, unpinned images, checksum mismatch and invalid signatures by default. A
package declaring `requires_advanced` is refused unless the user enables
advanced packages and trusts that package explicitly. Signed packages verify
against a pinned author key; unsigned packages require a global opt-in or a
one-time package trust action. Install never auto-starts the lab.
Exploit code runs in the attacker container, not on the host. See
`plan/lab.md` §“Lab packages”.

## ADR-015 — Lab sessions are reviewable and replayable

Status: accepted.

A completed lab stores its transcript, commands, exploit source, solution,
patch/detection notes, screenshots, and result. The learner can reopen the
session, read the solution, or reset the target and replay the lesson from
scratch. The transcript is local; reset removes target state, not the lesson
record. A replay starts from a clean target and a fresh run id.
