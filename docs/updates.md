# Signed updates and local data

Crucible verifies update content before using it. Nothing is downloaded,
installed, or deleted silently.

## Signed update envelopes

Both the CVE pack update channel and the app release check use one envelope
schema, `crucible.signed-update/v1`:

```json
{
  "schema": "crucible.cve-pack-update/v1",
  "payload": "<base64 of the exact payload bytes>",
  "payloadSha256": "<SHA-256 of the payload bytes>",
  "signature": "<hex Ed25519 signature over the payload bytes>"
}
```

The application verifies the payload digest and the Ed25519 signature over the
exact payload bytes with the pinned public key compiled into
`src-tauri/src/updates.rs`. The public key fingerprint shown in Settings is
`bd26765bad87c30b`. The private signing key is never stored in this repository;
keep it offline and pass its path to `scripts/sign_update.py`.

Rejected before any state change: malformed JSON, wrong schema, unknown fields,
oversized envelopes or payloads, invalid base64/hex, digest mismatch, invalid
signature, unknown signer key, missing pack content validation, a pack that
requires a newer app than this build, and a pack version that is not newer than
the active pack.

## CVE pack updates

The embedded pack is build-trusted. A user can install a newer signed pack as a
local file from **Settings → CVE pack updates**:

1. Build the pack content and regenerate `content/cve-pack/index.json` as
   described in [`cve-pack-authoring.md`](cve-pack-authoring.md), bumping
   `packVersion` and, when needed, `minAppVersion`.
2. Sign the exact `index.json` bytes:

   ```sh
   python3 scripts/sign_update.py \
     --schema crucible.cve-pack-update/v1 \
     --input content/cve-pack/index.json \
     --key /secure/offline/crucible-updates.key \
     --output /tmp/crucible-pack-2026.12.2.cvepack.json
   ```

3. In Settings, enter the absolute path of the signed envelope and choose
   **Preview update**. Preview verifies the signature, digest, pack schema and
   version and changes nothing on disk.
4. Review the pack version, entry/variant counts, dates, minimum app version,
   pack SHA-256 and signer fingerprint, tick the explicit confirmation checkbox,
   then choose **Install signed update**.

Install writes the verified payload to a private `0600` file under
`~/.local/share/crucible/cve-pack/` and records the single active update row in
SQLite schema v12 `cve_pack_updates`. The active pack is re-verified (digest and
signature against the pinned key) whenever it is loaded; a missing or tampered
file falls back to the embedded pack. `cve_pack`, `cve_run` and the Home Network
Audit use the active pack. **Restore bundled pack** removes the installed update
file and returns to the embedded pack.

There is no remote fetch, background polling, or automatic install.

## App release check

**Settings → App updates** performs a read-only, fixed-URL HTTPS read of
`packaging/update/release.json` from the `main` branch of the public repository
using a fixed-argv `curl` invocation (no shell, no redirects, `--proto =https`,
`--fail`, `--max-time`, `--max-filesize`). The response must be a signed
`crucible.release/v1` envelope verified with the same pinned key.

The parsed manifest contains `version`, `publishedAt`, `notes` and up to eight
assets with an HTTPS GitHub Releases download URL under
`https://github.com/Santolass06/crucible/releases/download/`, a SHA-256 and a
size. Settings shows the current and latest signed version, whether a newer
version exists, release notes, asset checksums and the signer/manifest
fingerprints. When a newer version exists, it shows the manual command

```sh
sudo pacman -U https://github.com/Santolass06/crucible/releases/download/vX.Y.Z/crucible-X.Y.Z-1-x86_64.pkg.tar.zst
```

to run after reviewing the checksum. The check never downloads the package,
never runs `pacman` or `sudo`, and never installs anything. Archived package
signatures and the manifest signature provide independent verification.

### Publishing a release manifest

1. Update `version` in `packaging/update/release.payload.json` and in the
   project manifests.
2. Put the released package name, GitHub Releases URL, SHA-256 and exact size
   in `assets` and update `notes` and `publishedAt`.
3. Sign the exact payload bytes into the envelope served by the fixed URL:

   ```sh
   python3 scripts/sign_update.py \
     --schema crucible.release/v1 \
     --input packaging/update/release.payload.json \
     --key /secure/offline/crucible-updates.key \
     --output packaging/update/release.json
   ```

4. Verify the manifest and pinned key consistency:

   ```sh
   python3 scripts/update_audit.py --self-test
   python3 scripts/update_audit.py
   ```

`packaging/update/release.pub.pem` is the public verification key. The audit
checks that it matches `UPDATE_PUBLIC_KEY_HEX`, verifies the envelope with
OpenSSL, compares the payload with `release.payload.json`, validates the
manifest schema/version/checksum/size/URLs and checks `artifacts/<asset>` when
present locally.

## Delete local data

Uninstalling the package keeps user data under `~/.config/crucible`,
`~/.local/share/crucible` and `~/.local/state/crucible`. **Settings → Delete
local data** shows a read-only inventory of those directories (categories,
file counts and bytes, row counts) and an explicit destructive action:

- Requires typing `DELETE` exactly and ticking the acknowledgement checkbox.
- Refuses while a normal app job, CVE check, or Home Network Audit is active.
- Clears every SQLite table (`search_fts`, projects, jobs, audits and children,
  CVE runs, Arsenal, WiFi handshakes/wordlists/cracks, MSF, lab sessions/images/
  packages/trust/media, BLE/HFP, GeoMac, CVE pack updates), checkpoints/truncates
  the WAL and VACUUMs so deleted rows are not left in free pages.
- Removes all app-owned files under the data/state/config directories without
  ever following symlinks outside; removes the settings file and resets the
  in-memory settings store to defaults, recreates private directories and
  returns the app to the first-run terms gate.
- Never removes system tools, packages, the binary, the helper, or the desktop
  entry. No deletion happens without the explicit confirmation.

The inventory shows `~`-relative paths so screenshots and logs do not expose a
home directory name.
