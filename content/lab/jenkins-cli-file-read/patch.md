# Patch

Jenkins 2.442 disables args4j `expandAtFiles`. The operational mitigations are
to keep the CLI port behind authentication or a reverse proxy and to rotate
any secrets that were readable while the version was vulnerable.

The lab pins the vulnerable 2.441 image and the fixed 2.442 image by digest.
Re-run the same CLI request against the patched control: the parser does not
expand `@`, the marker is absent and `/login` stays healthy.
