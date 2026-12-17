# Auth and IDOR

The target is a tiny document portal. It authenticates a caller from the
`X-User` header and looks up `GET /documents?id=`. The vulnerable build checks
only that the caller is logged in; the patched build also checks that the
caller owns the requested document.

The lesson is broken object-level authorization: authentication answers "who
are you", while authorization must answer "may you read this object". Time:
about 30 minutes. Destructive: none; the two documents are synthetic and local.
