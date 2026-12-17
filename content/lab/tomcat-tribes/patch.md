# Patch

Tomcat 9.0.117 restores the rethrow in EncryptInterceptor so unauthenticated
frames never reach deserialization. The patched control builds the same cluster
configuration on the 9.0.117 base image; both base digests are pinned in the
manifest.

Disable the cluster receiver when clustering is not needed and use TLS-PSK
where available. Re-run the exploit against the patched control: the plaintext
frame is dropped, the marker is absent and port 8080 stays healthy.
