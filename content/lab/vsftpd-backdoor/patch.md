# Patch

The fix is not a code patch: it is using the clean source tarball and
verifying its SHA-256 before building. The patched control builds the clean
vsftpd 2.3.4/2.3.5 source with the same Containerfile and pinned base.

The lab never publishes port 6200 to the host. Re-run the same exploit against
the patched control: the backdoor branch is absent, port 6200 is closed, the
marker is absent and the FTP service stays healthy.
