# Jenkins CLI file read

Jenkins 2.441 expands `@path` arguments in its CLI parser before checking
authentication. An unauthenticated client can ask the CLI to read a file and
the error message echoes the first lines. The lesson is that argument-parser
features are attack surface, and a file read becomes an RCE primitive when the
file holds secrets.

The vulnerable image is pinned by digest; the patched control is the official
Jenkins 2.442 image, which disables `expandAtFiles`. Time: about 60 minutes.
Destructive: secret read inside the disposable target only. The lab target
contains only a marker file and no real credentials.
