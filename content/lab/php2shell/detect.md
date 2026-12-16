# Detection

- **Log signature:** OOM messages, Apache child respawns, and multipart
  requests with huge `Content-Length` carrying `PHP_SESSION_UPLOAD_PROGRESS`.
- **Network signature:** bursts of multipart POSTs followed by abnormal worker
  responses or memory-disclosure bytes in cookies.
- **Host artifact:** `memory.events` `oom`/`oom_kill` increments in the target
  cgroup, Apache child PIDs changing rapidly, PHP version below 8.4.27.

The reliable containment signal is the cgroup OOM event while the host stays
responsive. The patched target can still receive the same requests and does
not produce the marker.
