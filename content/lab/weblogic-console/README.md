# WebLogic console bypass

The target is Oracle WebLogic 12.2.1.3 from a pinned user-supplied image. A
doubly encoded `../` in `/console/css/` reaches `console.portal` without a
session, and the console deployment feature can install a WAR. The patched
control is built from user-supplied Oracle media with the January 2021 CPU;
see `patch.md` for the exact recipe and paths.

No proprietary image is redistributed. Load the pinned image from your own
licensed media and acknowledge the licence notice in the Lab page. Time:
about 60 minutes. Destructive: execution inside the disposable target only.
