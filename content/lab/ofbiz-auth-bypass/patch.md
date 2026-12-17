# Patch

The fixed release performs the password-change check from server-side session
state and removes the parameter path. Upgrade to 18.12.11 or newer; the pinned
patched control is 18.12.15.

Restrict `/webtools/control/ProgramExport` at the reverse proxy as defense in
depth. Re-run the exploit against the patched control: the request is rejected,
the marker is absent and the target stays healthy.
