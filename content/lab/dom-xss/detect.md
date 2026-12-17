# Detection

- **Log signature:** fetches of `/app.js` are ordinary; DOM XSS is visible in
  browser telemetry, CSP violation reports or client-side error reports, not
  in server access logs.
- **Network signature:** none reliably; a URL fragment is not sent to the
  server.
- **Host artifact:** source review finds `location.hash`, `location.search`,
  `document.cookie` or `postMessage` flowing into `innerHTML`, `eval`,
  `document.write` or a script URL.

The reliable control is a source audit plus a CSP that forbids inline script;
a request log alone cannot see the payload.
