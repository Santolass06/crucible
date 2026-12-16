# Patch

Vite 7.3.8 escapes the URL-derived module ID before embedding it in generated
JavaScript. The operational mitigation is to bind the dev server to loopback
and use `server.allowedHosts` behind an authenticated proxy; that reduces
exposure but is not the code fix.

The lab builds both variants from `target/Containerfile` with the
`VITE_VERSION` build argument, so the patched control uses the same source
tree and base image. Re-run the same exploit against the patched control: the
response does not contain the marker and `/` stays healthy.
