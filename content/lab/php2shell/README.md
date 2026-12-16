# PHP2Shell

PHP 8.4.26 Apache has an engine-level memory-safety bug: an OOM during request
startup longjmps out of cleanup, and the next request on the reused worker can
observe stale state. The public MIT labs show the full chain; this lab keeps
an annotated reimplementation and a disposable `php:8.4.26-apache` target.

This is the catalog's reference destructive container lab. It triggers OOM
and can kill Apache children. The runner applies 1 CPU, 512 MB memory (no
swap), 128 PIDs and a 5-minute wall clock; the host must stay responsive.
The patched control is `php:8.4.27-apache`. Time: about 90 minutes. Warning
badge is always shown in the Lab catalog; Safety Mode does not gate labs.
