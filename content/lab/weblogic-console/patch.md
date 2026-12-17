# Patch

Apply the January 2021 Oracle Critical Patch Update; the console adds a path
check and requires a session before dispatching console.portal. The patched
control is user-supplied media built with the CPU, pinned locally; see the
image plan note.

User-supplied path: build a local image from your licensed WebLogic 12.2.1.3
media for the vulnerable target, and the same install plus the January 2021
CPU for the patched control. The manifest's patched image recipe stays
explicit rather than bundling vendor files. Re-run the exploit against the
patched control: the console redirects to login, the marker is absent and
`/console/login/LoginForm.jsp` stays healthy.
