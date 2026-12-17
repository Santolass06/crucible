# SSRF

The target exposes `/fetch?url=` and an internal-only endpoint
`/internal/metadata`. The vulnerable build asks the URL library to fetch any
user-supplied URL, including one pointing at the target's own loopback, and
returns the body. The patched build resolves the hostname and refuses loopback,
private, link-local and reserved destinations.

The lesson is that the server is a confused deputy: a request from outside is
replayed with the server's network position. Time: about 30 minutes.
Destructive: none; only the target's own loopback metadata is requested.
