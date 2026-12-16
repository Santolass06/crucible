# Detection

- **Log signature:** POST requests with `Next-Action` and a multipart Flight
  body containing `$@` or `$F` references; server-side `Function` constructor
  errors.
- **Network signature:** single-request RCE-shaped multipart payloads to a
  Server Function endpoint from an unexpected client.
- **Host artifact:** `react-server-dom-*` versions below 19.2.1 or Next.js
  below 15.5.10 in the lockfile; a new process spawned by the Node server.

The reliable signal is the Flight graph payload plus the vulnerable package
version. A WAF rule on `Next-Action` is fragile and is a mitigation, not a
patch.
