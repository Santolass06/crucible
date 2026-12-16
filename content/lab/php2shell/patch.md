# Patch

PHP 8.4.27 fixes the OOM longjmp/request-state bug. The operational mitigation
is to set `session.upload_progress.enabled=0` and bound request body size while
the engine upgrade is pending. That mitigation is not the patch: it removes
the reachable upload-progress path, while the release fixes the state bug.

The vulnerable and fixed targets are pinned official images. Re-run the
exploit against the fixed target: the marker is absent and the Apache target
stays healthy. The lab's limits stay equal to the manifest limits; raising
memory above the declared limit is refused.
