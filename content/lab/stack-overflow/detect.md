# Detection

- **Log signature:** the service log records a rejected or truncated line, or
  the process crashes with stack-smashing diagnostics when built with
  `-fstack-protector`.
- **Network signature:** a request line larger than the declared name field
  (over 32 bytes) followed by a privilege or role change in the response.
- **Host artifact:** compiler hardening review finds `strcpy`/`gets`/`sprintf`
  into fixed stack buffers; `checksec` shows missing stack protector or PIE in
  a build that should have them.

The deterministic signal for this lab is the marker in the response after a
32-byte boundary crossing. The patch keeps the service healthy and the marker
absent for the identical request.
