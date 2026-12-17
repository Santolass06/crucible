# Detection

- **Log signature:** `SSH_MSG_CHANNEL_OPEN` or `SSH_MSG_CHANNEL_REQUEST` events
  with no authenticated user, and a shell spawned by `beam.smp`.
- **Network signature:** channel open and exec packets in the transport stream
  before a successful USERAUTH_SUCCESS.
- **Host artifact:** Erlang/OTP versions before 27.3.3, 26.2.5.11 or 25.3.2.20.

The reliable signal is a channel request processed before authentication.
