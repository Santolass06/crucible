# TeamCity authentication bypass

The target is JetBrains TeamCity 2023.11.3, a proprietary CI server used in
evaluation mode. The JSP dispatcher accepts `?jsp=/app/rest/server;.jsp`; the
authentication filter treats the path as static while the servlet runs the
admin REST endpoint. The patched control is the pinned 2023.11.4 image.

No TeamCity image is redistributed by Crucible. Load both pinned images from
your own licensed media into local Podman and acknowledge the licence notice in
the Lab page; Crucible never pulls them. Time: about 60 minutes. Destructive:
execution inside the disposable target only.
