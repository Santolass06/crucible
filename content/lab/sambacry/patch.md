# Patch

Samba 4.6.4 (and the 4.5.10 / 4.4.14 backports) restrict module loading to
the configured modules directory and reject paths from writable shares. Build
or pin that release for the patched control; the manifest records the recipe
because no patched image is redistributed here.

Do not expose writable shares to untrusted networks and mount them `noexec`.
Re-run the exploit against the patched control: the upload is refused or not
loaded, the marker is absent and port 445 stays healthy.
