# vsftpd 2.3.4 backdoor

The target builds vsftpd 2.3.4 from source. The infected tarball contains a
hidden branch in the username parser: a username containing `:)` makes the
process spawn a shell on TCP 6200. The lesson is supply chain: the version
string looked right, but the build artifact was modified. The clean control
is the same version built from the official tarball.

The lab builds vulnerable and patched variants from `target/Containerfile`
with the pinned Debian base; the build step needs network access for the
source tarballs, so it is an explicit prefetch/build step, never a silent pull
at start. Time: about 45 minutes. Destructive: execution inside the disposable
target only. Port 6200 is never published to the host; it stays on the lab
network.
