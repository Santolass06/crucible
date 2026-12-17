# Patch

GitLab 19.3.2 fixes the path handling; the pinned patched control is 19.4.1.
The lab request percent-encodes the `files` route segment and reads
`gitlab.yml`; the patched control never opens the file before authorizing.

Upgrade and put GitLab behind an authenticating proxy where possible. Re-run
the exploit against the patched control: no file fragment is reflected, the
marker is absent and `/users/sign_in` stays healthy.
