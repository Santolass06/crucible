# Detection

- **Log signature:** `GET /fetch?url=` with an encoded loopback, private or
  link-local address, or an unusual external host.
- **Network signature:** outbound requests from the web process to internal
  management addresses or cloud metadata endpoints.
- **Host artifact:** URL fetchers that pass user input directly to an HTTP
  client without scheme, address or redirect validation.

The reliable signal is an outbound connection to an unrelated destination
triggered by an inbound request.
