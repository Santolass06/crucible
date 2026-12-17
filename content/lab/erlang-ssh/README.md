# Erlang/OTP SSH pre-auth channel request

The target runs a small Erlang SSH daemon on port 2222 with password
authentication. The vulnerable build uses Erlang/OTP 27.3.2, where an SSH
channel open and exec request is processed before the user authenticates. The
patched build uses 27.3.3, which enforces protocol order before channel
requests.

The lesson is that protocol state machines must enforce order, and a pre-auth
RCE can be a missing state check. Time: about 45 minutes. Destructive:
execution inside the target container only.
