# Detection

- **Log signature:** `GET /documents?id=` returning 200 for ids that do not
  belong to the authenticated principal, or bursts of sequential ids.
- **Network signature:** repeated object-id enumeration from one session.
- **Host artifact:** handlers that load by primary key and only check a session
  flag afterwards.

The reliable signal is a successful cross-owner read, not a 403 or a missing
id on its own.
