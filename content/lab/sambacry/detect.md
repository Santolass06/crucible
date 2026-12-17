# Detection

- **Log signature:** a new shared object written to a share followed by smbd
  loading that path, and `is_known_pipename` RPC traffic.
- **Network signature:** SMB write of an ELF shared object and a named-pipe open
  with a filesystem path.
- **Host artifact:** writable share definitions and Samba versions before
  4.6.4/4.5.10/4.4.14.

The reliable signal is smbd loading a module from a share path.
