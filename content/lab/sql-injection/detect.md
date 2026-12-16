# Detection

- **Log signature:** `/user?id=` with SQL keywords (`UNION`, `SELECT`, `--`,
  `'`) or URL-encoded equivalents; repeated syntax errors are a strong hint.
- **Network signature:** a response body or error message that contains
  database output not produced by the normal lookup path.
- **Host artifact:** source review finds string formatting into
  `cursor.execute`; query logs show non-parameterized statements.

The reliable signal is the marker or database error in the response combined
with the request parameter. A benign id containing a quote also triggers a
request signature, so verify with the patched control.
