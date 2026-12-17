# Detection

- **Log signature:** heartbeat records whose payload length does not match the
  record length, or TLS alerts from the heartbeat parser.
- **Network signature:** a heartbeat response larger than the payload that was
  sent, or a `ssl-heartbleed` alert.
- **Host artifact:** OpenSSL 1.0.1 through 1.0.1f and TLS servers advertising
  the heartbeat extension.

The reliable signal is leaked bytes in a heartbeat response, not a version
banner alone.
