# Terms, Safety Notice, and Acceptable Use

Crucible is free software under the GNU General Public License v3.0.
This notice explains the intended use and the risks of the optional destructive
features. It is not an additional license condition and does not restrict the
rights granted by GPL-3.0. It is accepted once, at first run, and is stored with
the app settings as `terms_accepted_version`.

## Intended use

Use Crucible only on devices you own or on devices for which you have explicit,
documented permission to test. You are responsible for complying with the laws
of your jurisdiction, with the rules of the network you use, and with the
authorization you were given. Do not use it to access, disrupt, or surveil
systems or people without permission.

## No warranty

The software is provided "as is", without warranty of any kind. The authors are
not responsible for damage, data loss, service disruption, legal consequences,
or any other outcome of using it. You accept that security testing can crash,
reboot, or brick a device, can interrupt a network, and can leave evidence on
the target.

## Lab and Destructive modes

Intrusive and destructive checks are off by default. The global **Safety Mode**
has three settings:

- **Safe** — read-only probes and version/firmware evidence.
- **Lab** — intrusive checks that exercise the bug without permanent damage,
  such as a login bypass whose session is discarded or an active pairing probe.
- **Destructive** — availability-impacting demos that can crash, reboot, or
  otherwise disrupt a target.

These modes are intended for owned lab devices, never for production systems or
third-party infrastructure. The app shows a persistent badge while a non-safe
mode is on and records the actions in the local audit log. There is no
per-action consent prompt; the global acceptance of this notice and the Safety
Mode selector are the authorization boundary.

## What this project will not build

The project does not ship ransomware, persistence on real devices or the host,
credential exfiltration, autonomous propagation, or its own interactive
remote-code-execution console. Metasploit is exposed as a separate,
general-purpose framework; what you run in `msfconsole` is your choice and your
responsibility. Destructive Mode may run a reviewed RCE proof that sends a
fixed, harmless command (such as `id`, `whoami`, or a unique marker) and stops.
Crucible's own proof runner does not accept arbitrary commands, open a reverse
shell, write files, or persist on a real device.

If you choose **Shared adapter** mode, Crucible may use the primary WiFi
interface for monitor, capture or injection. That can disconnect your normal
network; the app warns and attempts to restore the interface, but you accept the
risk. An external adapter is recommended.

The **local lab** is different: it runs intentionally vulnerable targets in
disposable containers or VMs, on an internal network with no route to the host
LAN or the internet. Interactive shells, arbitrary commands, destructive
exploits, and persistence demonstrations are allowed there because there is no
real target. Persistence is written inside the target and removed by reset or
snapshot revert; nothing persists on the host. The lab is for learning; it is
not a gateway to attack external systems.

BLE privacy levels A/B/C control account-key persistence and HFP capture. Level
C can upload HFP audio only to a user-provided endpoint, explicitly per run,
over TLS; there is no default endpoint and no automatic upload. Do not capture
audio of people who have not consented.

## Privacy

The app stores data locally. It does not upload captures, credentials, BLE
addresses, or scan results unless the user explicitly exports or shares them.
Logs may contain target addresses and command output; review them before
sharing. Keep the data directory private.

## Third-party content

CVE checks, Nuclei templates, Metasploit modules, and WhisperPair research keep
their own licenses and attribution. See `THIRD-PARTY-NOTICES.md`.

## Acceptance

By selecting "I understand and accept" at first run, you confirm that you will
use the app only for authorized testing and that you understand the risks of
Safety Mode. If you do not accept, do not use the app.
