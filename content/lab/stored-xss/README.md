# Stored XSS

The target is a tiny guestbook. A message is stored by `POST /guestbook` and
replayed on `GET /` to every later visitor. The vulnerable build concatenates
each stored message into the HTML response; the patched build escapes each
message with `html.escape` at render time.

The lesson is that stored input crosses a trust boundary twice: when it is
written and when it is read. Encoding at the output context protects every
reader, while filtering only on input tends to miss alternate spellings. Time:
about 30 minutes. Destructive: none; the target is local and disposable.
