# Detection

- **Log signature:** requests to protected routes carrying
  `x-middleware-subrequest`, or a 200 on `/admin` without a session cookie.
- **Network signature:** the same sensitive header repeated across paths.
- **Host artifact:** Next.js versions before 15.2.3 with authorization only in
  middleware.

The reliable signal is a protected page rendered without a session while the
header is present.
