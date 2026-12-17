# Patch

Erlang/OTP 27.3.3 rejects channel requests until userauth has succeeded. The
patched control builds the same daemon on the 27.3.3 base image; the Containerfile
takes `BASE_IMAGE` and the manifest pins both base digests.

Upgrade Erlang/OTP and restrict SSH exposure. Re-run the exploit against the
patched control: the channel request is refused before authentication, the
marker is absent and port 2222 stays healthy.
