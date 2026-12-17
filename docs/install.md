# Installing Crucible

Crucible targets Arch Linux and Omarchy on `x86_64`. The release package is a
standard Arch package that installs the desktop binary, the root-owned
`crucible-helper`, the polkit policy, a desktop entry, icons and documentation.
Optional security tools are not vendored; the package lists them as optional
dependencies and Doctor reports which ones are present.

For the first run after installation, see [`first-run.md`](first-run.md). For
the isolation model, see [`adapter-isolation.md`](adapter-isolation.md).

## Build from source

Requirements: the packages named in `packaging/arch/PKGBUILD`
(`webkit2gtk-4.1`, `gtk3`, `libsoup3`, `polkit`, Rust, Node, npm, `gcc`,
`pkgconf`, plus `base-devel` for `makepkg`). `scripts/bootstrap.sh` installs the
wider security toolchain used by the optional modules.

```sh
git clone https://github.com/Santolass06/crucible.git
cd crucible
npm ci
scripts/test.sh
scripts/package-arch.sh
```

`scripts/package-arch.sh` refuses a dirty tree by default, archives the committed
source, injects the archive SHA-256 into the PKGBUILD and runs `makepkg` in a
scratch directory. The package is written to `artifacts/` together with a
`.sha256` file. It never installs anything and never calls `sudo`.

Install the built package explicitly:

```sh
sudo pacman -U artifacts/crucible-0.1.0-1-x86_64.pkg.tar.zst
```

The same PKGBUILD can be used from a release source tarball whose
`sha256sums` entry is the published archive digest, and it can be built in a
clean chroot with the usual Arch tooling.

## Package contents

| Path | Purpose |
|---|---|
| `/usr/bin/crucible` | Tauri desktop application |
| `/usr/lib/crucible/crucible-helper` | Root-owned privilege helper, mode 0755, JSON verbs only, no shell |
| `/usr/share/applications/com.santolass.crucible.desktop` | Application launcher entry |
| `/usr/share/icons/hicolor/*/apps/crucible.*` | Application icons (32 to 512 px and scalable SVG) |
| `/usr/share/polkit-1/actions/com.santolass.crucible.helper.policy` | polkit action for `pkexec /usr/lib/crucible/crucible-helper` |
| `/usr/share/metainfo/com.santolass.crucible.metainfo.xml` | AppStream metadata |
| `/usr/share/crucible/sudoers/crucible-helper.example` | Optional, never installed, helper-only sudoers example |
| `/usr/share/crucible/udev/70-crucible-rfkill-uaccess.rules` | Optional `/dev/rfkill` uaccess rule example |
| `/usr/share/licenses/crucible/LICENSE` | GPL-3.0 license text |
| `/usr/share/doc/crucible/` | README, terms, attribution, notices and these docs |

## Privilege setup

The app runs as your user. WiFi isolation operations are sent to the
root-owned helper through `pkexec` (or the optional helper-only sudoers rule).
The helper validates typed JSON requests, accepts no generic command execution
and drops to the invoking user with only the capabilities it needs. The app
never runs a shell.

### polkit (default)

The package installs an action for `/usr/lib/crucible/crucible-helper` with
`allow_active=auth_admin_keep`: the active session is prompted through a polkit
authentication agent and the authorization is kept briefly. Install and run an
agent if your desktop does not start one, for example:

```sh
sudo pacman -S hyprpolkitagent
```

Doctor on the Home page reports whether the helper, the polkit policy and a
polkit authentication agent are present and shows remediation text when one is
missing. If no agent is available, either start one or use the optional
sudoers rule below.

### Optional helper-only sudoers rule

This rule removes repeated prompts but stays scoped to the helper path. It is
not installed by the package.

```sh
sudo install -Dm0440 /usr/share/crucible/sudoers/crucible-helper.example \
  /etc/sudoers.d/crucible-helper
sudo visudo -cf /etc/sudoers.d/crucible-helper
```

The example uses `%wheel`; replace it with your user or a narrower group if
you prefer. It grants `NOPASSWD` only to `/usr/lib/crucible/crucible-helper`.
Remove the file with `sudo rm /etc/sudoers.d/crucible-helper` to revert.

### Optional udev rule

Some desktops do not grant the active session access to `/dev/rfkill`. The
package ships an optional example; it is not installed into the active udev
rules directory.

```sh
sudo install -Dm0644 /usr/share/crucible/udev/70-crucible-rfkill-uaccess.rules \
  /etc/udev/rules.d/70-crucible-rfkill-uaccess.rules
sudo udevadm control --reload-rules
sudo udevadm trigger --subsystem-match=misc
```

Remove that file and reload udev to revert.

## Verify the installation

```sh
pacman -Qi crucible
pacman -Ql crucible
desktop-file-validate /usr/share/applications/com.santolass.crucible.desktop
stat -c '%a %U:%G %n' /usr/lib/crucible/crucible-helper
printf '%s\n' '{"verb":"self-check"}' | pkexec /usr/lib/crucible/crucible-helper
```

The last command should print a JSON response with `"ok":true`. Without a
polkit agent, use `sudo` instead of `pkexec` or install the optional sudoers
rule.

## Updating and uninstalling

Build and install a newer package with `scripts/package-arch.sh` and
`sudo pacman -U ...`. Database migrations preserve projects, jobs, audits, lab
sessions, BLE data, GeoMac pins and HFP metadata; back up
`~/.local/share/crucible/` if you need an extra copy. Settings → App updates
checks the signed release manifest read-only and shows the manual `pacman -U`
command; Settings → CVE pack updates previews and installs a newer local signed
pack after verification. Neither downloads or installs silently; see
[`updates.md`](updates.md).

Remove the application and helper without touching user data:

```sh
sudo pacman -Rns crucible
```

The package does not remove projects, evidence, labs, captures, settings or
logs. To delete them explicitly from the app, use **Settings → Delete local
data** (type `DELETE`, tick the acknowledgement); it clears the database rows,
files and settings and returns to the first-run terms gate without touching
system tools or packages. Or remove the directories directly after
uninstalling:

```sh
rm -rf ~/.config/crucible ~/.local/share/crucible ~/.local/state/crucible
```

System security tools installed separately are never removed automatically.

## Rollback and troubleshooting

- **Helper missing or untrusted**: reinstall the package. Doctor requires a
  regular executable root-owned file at `/usr/lib/crucible/crucible-helper`
  that is not group or world writable.
- **`pkexec` fails**: check that a polkit agent is running; Doctor reports it.
  The optional sudoers rule is the documented fallback.
- **Package build fails on checksum**: build with `scripts/package-arch.sh` so
  the source archive hash is injected, or use a published release tarball and
  its published `sha256sums`.
- **Old helper binary**: a package upgrade replaces the helper with the release
  build; verify the path and mode with the commands above.
- **Data location**: settings live at `~/.config/crucible/settings.json`, data
  at `~/.local/share/crucible/` and logs/jobs at
  `~/.local/state/crucible/`. They stay outside the repository.
