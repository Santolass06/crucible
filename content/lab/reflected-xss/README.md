# Reflected XSS

The target is a tiny Python search page on the lab network. It reads `q` from
the query string and echoes it into the HTML response. The vulnerable build
concatenates the query into the page; the patched build escapes it with
`html.escape` at the sink.

The lesson is that validation and encoding belong at different boundaries:
the input is valid text, and the output context (HTML body) decides the
encoding. The vulnerable response contains a raw `<script>` element; the
patched response contains only escaped text.

Time: about 30 minutes. Destructive: none. The target is local and disposable;
no real device is contacted. Run the vulnerable target, run the exploit from
the attacker container, then start the patched control and run the same
exploit again. The marker must disappear while the target stays healthy.
