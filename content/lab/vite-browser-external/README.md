# Vite browser-external

The target is the Vite dev server pinned to 7.3.7, the vulnerable version in
the December 2026 advisory. The dev server resolves two virtual modules whose
IDs come from the request URL; the generated JavaScript embeds the ID without
escaping. A crafted `__vite-browser-external:` request closes the template and
can reach the module graph and `eval`.

The lab builds the vulnerable and patched images locally from the same
Containerfile with `VITE_VERSION=7.3.7` or `7.3.8`, using the pinned Node base.
The first build needs the base image local; review and approve its digest in
the Lab page, then start never pulls silently. Time: about 45 minutes.
Destructive: execution inside the disposable target only. The real root cause
is exposing a dev server with `--host`; the patch is 7.3.8.
