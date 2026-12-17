# Heartbleed

The target is a pinned nginx with OpenSSL 1.0.1c. The TLS heartbeat extension
trusts the client-declared payload length; a one-byte payload with a 64 KB
declared length makes the server copy adjacent memory into the response. The
patched control is OpenSSL 1.0.1g or a modern TLS stack with heartbeats
disabled; see `patch.md`.

The lesson is that length fields are a trust boundary and a read-only bug can
disclose secrets. Time: about 45 minutes. Destructive: secret read inside the
target only; no real key is used.
