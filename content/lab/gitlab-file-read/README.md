# GitLab file read

The target is the pinned GitLab 19.3.1 Omnibus image. A percent-encoded
`files` segment in the repository API reaches Rails path handling before
project authorization; a reflected parser error discloses local file bytes.
The patched control is the pinned 19.4.1 image. This lab is heavy: it asks for
6 GB of memory and 4 CPUs, so the catalog hides it on hosts without the
budget.

The lesson is authorization must precede I/O and errors are an exfiltration
channel. Time: about 90 minutes. Destructive: secret read inside the target.
