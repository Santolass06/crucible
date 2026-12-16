# Patch

React 19.2.1 and Next.js 15.5.10 harden the Flight decoder and restrict
callable references. The framework fix is a decoder change, not a filter on
the `Next-Action` header.

Rebuild the app with `next@15.5.10` and `react@19.2.1`, pin the resulting
image by digest, and start it as the patched control. The lab never silently
pulls an image; review the digest and approve it first. Re-run the same
multipart request: the marker is absent and `/` stays healthy.
