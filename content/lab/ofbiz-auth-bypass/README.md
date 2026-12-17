# Apache OFBiz authentication bypass

The target is the pinned OFBiz 18.12.10 image. The login flow lets a request
parameter `requirePasswordChange=Y` satisfy an internal check, so the
`ProgramExport` endpoint is reachable without an authenticated session and a
Groovy script runs. The patched control is the pinned 18.12.15 image.

The lesson is authentication state kept in a parameter and an admin feature
that evaluates code. Time: about 45 minutes. Destructive: execution inside the
target only.
