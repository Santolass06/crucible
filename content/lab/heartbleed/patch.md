# Patch

OpenSSL 1.0.1g checks the declared heartbeat length against the actual payload
before copying. The manifest records a patched recipe because no pinned fixed
image is redistributed here; build 1.0.1g with the same nginx configuration or
use a modern nginx image with the heartbeat extension disabled.

Re-run the exploit against the patched control: the server rejects the
mismatched heartbeat, no extra bytes are returned, the marker is absent and
port 443 stays healthy.
