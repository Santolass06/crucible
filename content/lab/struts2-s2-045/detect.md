# Detection

- **Log signature:** `Content-Type` headers containing `%{`, `#_memberAccess`
  or `ProcessBuilder`, and multipart parse errors.
- **Network signature:** a single request whose Content-Type carries an OGNL
  expression rather than a MIME type.
- **Host artifact:** Struts versions below 2.3.32/2.5.10.1, or `ProcessBuilder`
  in JVM logs.

The reliable signal is an expression evaluated from a header, not merely a
malformed Content-Type.
