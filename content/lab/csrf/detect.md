# Detection

- **Log signature:** a state-changing POST with no `Origin`/`Referer` or with a
  foreign `Origin`, or a `403` from the token check.
- **Network signature:** a cross-site form POST to `/transfer` carrying only
  ordinary cookies.
- **Host artifact:** a sensitive route that changes state without validating a
  synchronizer token or a strict same-site cookie.

The reliable signal is a state change accepted without the token, not merely a
POST missing a header.
