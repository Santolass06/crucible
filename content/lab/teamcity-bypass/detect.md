# Detection

- **Log signature:** request paths containing `;.jsp` or `?jsp=` to `/app/rest/`
  without an access token.
- **Network signature:** unauthenticated 200 responses from admin REST routes
  and new admin tokens created from unfamiliar IPs.
- **Host artifact:** TeamCity versions before 2023.11.4, new admin users, and
  build steps that run shell commands.

The reliable signal is an admin endpoint answering without authentication.
