# Detection

- **Log signature:** FTP usernames containing `:)` or `:);` and an unexpected
  child `/bin/sh` spawned by `vsftpd`.
- **Network signature:** a listener on TCP 6200 inside the container after an
  FTP login attempt; connections to 6200 from the lab network.
- **Host artifact:** source tarball hash mismatch against the official
  release, unexpected `execve` in `vsftpd` symbols or build logs.

The reliable signal is the 6200 listener plus the `:)` username. A normal FTP
login to the patched control never opens 6200.
