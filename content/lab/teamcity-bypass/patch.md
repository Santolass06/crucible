# Patch

TeamCity 2023.11.4 normalizes the path before the filter and dispatcher and
removes the `;.jsp` bypass. Upgrade the server and keep the UI off untrusted
networks.

User-supplied path: load `docker.io/vulhub/teamcity@sha256:5afb2a...` and
`docker.io/jetbrains/teamcity-server@sha256:9606bd...` from your own licensed
copies; both references are pinned by digest and never pulled by the app.
Re-run the exploit against the patched control: the request returns 401/404,
the marker is absent and `/login.html` stays healthy.
