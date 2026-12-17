# DOM XSS

The target serves a page and a small script. The script reads
`location.hash`, decodes it and writes it into the page. In the vulnerable
build the sink is `innerHTML`; in the patched build it is `textContent`.

The lesson is that the server never sees the payload in a DOM XSS: the browser
is both source and sink. The lab exploit fetches `/app.js` and verifies which
sink the target ships, so it is deterministic and needs no browser. Time: about
30 minutes. Destructive: none; the target is local and disposable.
