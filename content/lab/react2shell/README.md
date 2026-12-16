# React2Shell

The target is Next.js 15.5.6, which bundles a vulnerable React Server
Components Flight decoder. A multipart Server Function request with a crafted
Flight graph reaches a `$`-prefixed callable reference and invokes a function
in the server process. The lesson is protocol deserialization: the decoder
trusts the shape of the graph it receives.

The vulnerable image is pinned by digest. The patched control is Next.js
15.5.10 with React 19.2.1; no pinned patched image is published in the lab
catalog, so `patch.md` records the rebuild recipe and the Lab page refuses
patched start until that image exists. Time: about 75 minutes. Destructive:
execution inside the disposable target only.
