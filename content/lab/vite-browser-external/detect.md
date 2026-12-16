# Detection

- **Log signature:** requests containing `__vite-browser-external` or
  `__vite-optional-peer-dep`; `/@fs/` reads outside the project root.
- **Network signature:** generated module responses containing `new Worker`,
  `import.meta.glob` or unexpected `eval` calls; a dev server bound to
  `0.0.0.0`.
- **Host artifact:** Vite version below 7.3.8 in `package.json`/lockfile, and
  a process listening on a non-loopback interface.

The reliable signal is the unescaped module response plus the vulnerable
version. A normal request to the dev server does not contain the marker.
