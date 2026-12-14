# Local lab

The lab is the place for real RCE, destructive demos, DoS experiments, and
famous exploits. It is deliberately vulnerable, local, disposable, and isolated
from the host and the LAN. The CVE pack on real devices stays proof-only; the
lab is where the full exploit code and the explanation live.

## Goals

- Reproduce a CVE end to end against a target you control.
- Show the annotated exploit code and explain why each step works.
- Show the patch diff, the detection signature, and the mitigation.
- Allow destructive and availability-impacting exercises without risking a real
  device or network.
- Reset everything with one action.

## Separation from Safety Mode

The lab is not gated by Safety Mode. It is a separate, isolated, disposable
surface: every lab is available, with its own destructive badges, stop and
reset. Safety Mode only governs the normal app's CVE content on real devices.
Stopping or lowering Safety Mode does not stop a lab; the Lab page owns that
lifecycle.

## Isolation model

- One container network per lab, created with `--internal` so it has no route to
  the host LAN or the internet.
- Rootless Podman by default. No host bind mounts except a read-only content
  directory and the lab's own scratch volume.
- The app reaches the target through a loopback port published by the lab
  network, or through `podman exec` for the guided shell.
- CPU, memory, and PID limits per target. A DoS lab cannot exhaust the host.
- A per-lab token identifies the target. By default the lab runner refuses any
  target that is not in the current lab network, public IPs, host interfaces,
  and the default route. It also rejects host mounts, the Docker socket,
  `--privileged`, `--network host` and unpinned images.
- **Advanced local labs** may opt into host access: host mounts, privileged,
  host network, Docker socket or unpinned images. They require a global
  “Allow advanced lab capabilities” setting and are labeled
  “host-integrated — not isolated”. They are never part of the default catalog.
- Imported/shared packages run with the default guard. A package that declares
  `requires_advanced` is refused unless the user enables advanced packages and
  trusts that package explicitly.
- VMs (Windows 7/2008 R2, Metasploitable) run on a host-only QEMU network with
  snapshots and no bridged adapter.
- Teardown: stop containers, remove the network and volumes, kill orphan
  processes, verify no listening port remains.

## Target catalog

### Catalog shape

The catalog is concept-first: tracks, tiers, prerequisites and recommended
paths; CVE labs are a subset. The launch set is 28 labs, not hundreds: 8 CVE
Tier 1, 12 CVE Tier 2 and 8 concept web labs. See `plan/lab-catalog.md`.

## Tier 1 containers (build first)

The research report `research/upstream/lab-cves.md` ranks Tier 1 by one-click
reproducibility and teaching value:

1. Log4Shell — CVE-2021-44228 (Solr 8.11.0 + LDAP callback)
2. Spring4Shell — CVE-2022-22965 (Spring 5.3.17 WAR)
3. PHP2Shell — CVE-2026-109618/109619 (`php:8.4.26-apache`; DoS containment
   reference)
4. Vite `__vite-browser-external` — CVE-2026-140097 (`vite@7.3.7 --host`)
5. React2Shell — CVE-2025-55182 (Next.js RSC)
6. Jenkins CLI file read — CVE-2024-23897
7. Shellshock — CVE-2014-6271 (Bash CGI)
8. vsftpd 2.3.4 backdoor — CVE-2011-2523

Tier 2 adds Next.js middleware, Tomcat partial PUT, Struts2 S2-045, OFBiz,
GitLab file read (heavy: 4–6 GB RAM), TeamCity, WebLogic, SambaCry, Heartbleed,
Erlang SSH, WordPress wp2shell and Tomcat Tribes. Java2Shell is **not** a full
RCE lab yet: the public material is a crash/corruption trigger and needs an
AVX-512 VBMI host, so it stays Tier 3 as a memory-corruption lab with a
capability gate. Eight concept web labs ship with the launch set: reflected,
stored and DOM XSS, CSRF, SQLi, SSRF, auth/IDOR and deserialization. The first
three pilots are reflected XSS, SQL injection and stack overflow.

SEED Labs is a reference only: CC BY-NC-SA 4.0 is incompatible with GPL-3.0, so
we link/cite and recreate concepts with original text, code and targets. The
separate SEED Emulator is GPL-3.0. See
`research/upstream/seed-labs-analysis.md`.

### VM labs (second, optional)

- Metasploitable2 for network/service basics.
- Metasploitable3 Windows for EternalBlue and SMB exercises.
- Windows 7 SP1 / Server 2008 R2 for EternalBlue, BlueKeep, SMBGhost.
- Windows Server 2019 DC for Zerologon, PrintNightmare, PetitPotam.
- OpenWrt in QEMU for router/WPS exercises, paired with `mac80211_hwsim`.
- QEMU/libvirt is an optional user-installed backend, not the app's tool
  execution engine. Windows ISO media is user-supplied, checksum-pinned, and
  never redistributed.

### BLE labs

- Fast Pair provider simulator and a vulnerable accessory owned by the user.
- TTLock-style BLE lock simulator for key/pairing lessons.

## What the research changed

- **Java2Shell (CVE-2026-114938)** is not a full public RCE lab. The public
  material is a bounded crash/corruption trigger, and it needs a host with
  `avx512f`, `avx512bw`, `avx512vbmi` and `bmi2`. It stays Tier 3, gated by a
  CPU-capability check, and is taught as memory corruption.
- **PHP2Shell** is a working lab on `php:8.4.26-apache`. It triggers OOM and can
  kill every Apache child; it is the reference lab for cgroup containment.
- **Vite CVE-2026-140097** is the cheapest current lab: a `node` image,
  `vite@7.3.7 --host`, one crafted URL. It entered KEV on 2026-12-11.
- **GitLab CVE-2026-85706** is a one-request unauthenticated file read, but the
  image needs 4–6 GB RAM. Hide it on small hosts.
- **Exchange ProxyLogon/ProxyShell is rejected** as a disposable lab: two VMs,
  Active Directory, 16 GB+ and hours of setup.
- **Vulhub is MIT, but some images contain proprietary software.** WebLogic,
  ColdFusion, Confluence and Jira images are built from vendor media. The MIT
  license covers the compose files, not the vendor binaries. Do not redistribute
  those images; build locally from user-supplied media or mark the lab
  "user-supplied target".
- **No-license PoCs are link-only.** Reimplement the technique from the
  advisory and ship only MIT/BSD/Apache-2.0/GPL-3.0-compatible code.
- **Lab and pack share no execution path.** A lab exploit may open a shell; a
  pack check may not. The lab runner refuses any target outside the current lab
  network, and every exploit carries a target guard that rejects public IPs and
  host interfaces before sending a packet.

## Famous exploits to include

| Lab | What it teaches | Destructive? |
|---|---|---|
| EternalBlue / MS17-010 | SMBv1 pool corruption, kernel RCE, DoublePulsar | RCE; can crash unpatched target |
| BlueKeep / CVE-2019-0708 | RDP pre-auth, channel bind, BSOD risk | yes, lab only |
| SMBGhost / CVE-2020-0796 | SMB3 compression, crash, patch correlation | yes, lab only |
| Heartbleed | TLS heartbeat out-of-bounds read | info leak |
| Shellshock | CGI environment injection | RCE |
| vsftpd 2.3.4 | backdoor in a supply-chain build | RCE |
| Log4Shell | JNDI lookup, OAST callback | RCE |
| Spring4Shell | class loader / data binding | RCE |
| PHP2Shell | PHP OOM corruption | RCE, may crash worker |
| Java2Shell | HotSpot Base64 heap overflow | RCE, may crash JVM |
| Vite CVE-2026-140097 | dev-server virtual module injection | RCE |
| WPS Pixie Dust | WPS protocol weakness | router lab |

The lab may contain full exploit code, arbitrary commands after exploitation,
and persistence demonstrations. Persistence is confined to the disposable
target: a cron entry, a systemd unit, an SSH key or a file written inside the
container/VM is allowed and must disappear on reset or snapshot revert. The
default lab must not contain a worm, self-propagation, host persistence, host
mounts, a container escape, or a real-world credential harvest. A local
advanced lab may opt into host access with the global switch and a clear
host-integrated label; imported packages need the same `requires_advanced` flag
and explicit trust.

## Content layout

```
content/lab/<slug>/
  lab.yaml              # target, ports, limits, flags, reset policy
  target/               # Dockerfile / compose / VM definition
  exploit/              # annotated exploit code
  walkthrough.md        # step-by-step, with the CVE mechanics
  patch.md              # vendor patch and why it fixes it
  detect.md             # detection signature, logs, mitigations
  expected.json         # vulnerable and patched outcomes
```

`lab.yaml` fields: `id`, `title`, `cve`, `target`, `network`, `ports`,
`limits`, `destructive`, `reset`, `snapshot`, `walkthrough`, `exploit`,
`requires`, `licenses`.

## Learning flow

1. **Briefing** — what the target is, which CVE, what the learner should notice.
2. **Recon** — identify the service and version with the app's normal modules.
3. **Code** — annotated exploit source, with the vulnerable function and the
   patch diff side by side.
4. **Run** — start the target, run the exploit, observe the result. Destructive
   variants run only in the lab.
5. **Post** — if the exploit gives a shell, it is a shell inside the disposable
   target; inspect, then reset.
6. **Defend** — detection signature, patch, configuration, and a re-run that
   shows the exploit failing.
7. **Report** — a lab report with evidence, timeline, and lessons.
8. **Review/replay** — the completed session keeps the transcript, commands,
   exploit source, solution, patch/detection notes, and screenshots. Replay
   resets the target, starts a fresh run id, and keeps the old record.

## UI

- Drawer → **Lab**.
- Catalog cards with CVE, difficulty, destructive badge, and target type.
- Catalog visibility: a lab whose runtime is missing but installable is shown
  with the requirement and an install link; a lab the hardware cannot run
  (wrong architecture without binfmt, insufficient RAM) is hidden.
- A lab whose runtime is installed but stopped is shown with a Start button.
- Start / Stop / Reset buttons; a snapshot button for VMs.
- Embedded terminal for the target shell, including the full Metasploit lab
  profile.
- Side-by-side code viewer: exploit, vulnerable code, patched code.
- Completed-session view: transcript, commands, solution, screenshots, and
  replay.
- A progress checklist per lab.
- A persistent `LAB` badge and a banner that the target is local and disposable.

## Lab packages, authoring and sharing

Associations and instructors can create a lab and share it as a package:

```
my-lab.crucible        # zip container, validated before install
  manifest.json          # id, version, title, author, license, min app, runtime
  lab.yaml               # target, ports, limits, flags
  target/                # Dockerfile/compose or VM definition
  attacker/              # exploit client container; code runs here, not on host
  walkthrough.md
  patch.md
  detect.md
  expected.json
  checksums.sha256
  signature.ed25519      # optional but recommended
```

Import flow:

1. Open the package. Validate the zip: no absolute paths, no `..`, no symlinks,
   size limits, one manifest, checksums match.
2. Validate `lab.yaml`: no host mounts, no Docker socket, no privileged, no host
   network, no public target, resource limits present, images pinned by digest.
3. Show the manifest: author, license, required runtime, destructive badge,
   signature status, and what the lab will run.
4. Install into `~/.local/share/crucible/labs/<id>/<version>/`. Do not start it
   automatically.
5. Start explicitly from the Lab page. Exploit code runs in the `attacker`
   container on the lab network, never on the host.
6. Reset removes target/attacker state, not the installed package.
7. Export re-packs the lab with fresh checksums and the author's signature.

Trust model:

- Signed packages: verify against the author's public key. An association can
  publish a key and instructors can pin it.
- Unsigned packages: allowed only when the user enables “allow unsigned lab
  packages” globally, or trusts that package once at import. This is package
  trust, not per-attack consent.
- Invalid signature, checksum mismatch, host mount, privileged flag, or external
  network => refuse to install.
- Images are pulled only after the user sees the digest and agrees; no silent
  pull. Proprietary images stay user-supplied.

Authoring:

- Lab → Create lab: template, target definition, exploit container, walkthrough,
  patch, detection, expected result.
- “Test lab” runs the package in the normal lab network and verifies the
  vulnerable/patched outcomes.
- “Export” creates `.crucible`; the app never uploads it.
- A package can contain multiple labs; the import screen lets the user select
  which ones to install.

## Safety and tests

- A lab cannot be started without a free local port and a clean network name.
- A test asserts that a lab container cannot reach the host default route or a
  public IP.
- A test asserts that a destructive lab is killed by resource limits and the
  host stays responsive.
- A test asserts that reset removes containers, networks, volumes, and ports.
- A test writes a persistence marker inside the target, resets, and asserts the
  marker is gone.
- A test asserts that the lab runner rejects a public target or a host
  interface.
- A test asserts that the container has no host mount, no Docker socket, no
  host network, and no privileged flag.
- A test rejects a package with zip traversal, zip bomb, bad checksum, invalid
  signature, host mount, privileged flag, external network, or unpinned image.
- A test asserts that exploit code runs in the attacker container, not on the
  host.
- The lab is never exposed on a public interface; bind to `127.0.0.1`.

## Roadmap placement

- **M4B — Lab foundation (2–3 weeks)**: runner, isolation, reset, UI, Tier 1
  container labs (Log4Shell, Spring4Shell, PHP2Shell, Vite, React2Shell, Jenkins,
  Shellshock, vsftpd).
- **M5B — Exploit library (4–6 weeks)**: Tier 2 containers (Next.js, Tomcat,
  Struts2, OFBiz, TeamCity, WebLogic, SambaCry, Heartbleed, Erlang SSH,
  WordPress, Tomcat Tribes) with code walkthroughs and patch/detect material.
- **M6 — VM/radio tier (optional, 4–8 weeks)**: Metasploitable2/3, Windows
  legacy/AD targets, OpenWrt, WPS/KRACK. Requires user-supplied ISOs and an
  optional QEMU/libvirt backend.
- BLE lab runs alongside the WhisperPair milestone.

The lab is a separate product surface from the CVE pack: the pack proves a bug
on a real device with a fixed command; the lab teaches the full exploit against
a disposable target.

## Research backlog

The detailed ranking lives in `research/upstream/lab-cves.md`. Current candidates:

- Container: PHP2Shell (CVE-2026-109618/109619), Java2Shell (CVE-2026-114938),
  Vite (CVE-2026-140097), Log4Shell, Spring4Shell, Shellshock, Heartbleed,
  vsftpd 2.3.4, Jenkins, Tomcat, Struts2, OFBiz, Confluence, TeamCity,
  Next.js.
- VM: EternalBlue, BlueKeep, SMBGhost, Zerologon, PrintNightmare, PetitPotam,
  SambaCry, ProxyLogon/ProxyShell.
- Router/camera: WPS Pixie Dust/PIN, KRACK, Realtek CVE-2022-27255, ASUS
  CVE-2025-2492/59367, AVTECH CVE-2025-34065, Xiongmai CVE-2025-65856,
  Hikvision CVE-2017-7921, older D-Link/TP-Link auth bypasses.
- BLE: WhisperPair CVE-2025-36911, TTLock CVE-2026-112345, BLESA, KNOB,
  SweynTooth, Fast Pair simulator.
- Recent/high-value: TeamCity CVE-2026-136858 and CVE-2026-63077, FortiManager
  CVE-2026-147577, IIS CVE-2026-105519, .NET CVE-2026-142748, PAN-OS
  CVE-2026-0342, Next.js CVE-2025-29927.

Each candidate is scored on: reproducible locally, public PoC/license, destructive
containment, patch/detection walkthrough, current installed base, and teaching
value.
