# Detection

- **Log signature:** the HTTP access log shows `/search?q=` with a query
  containing `<script` or percent-encoded `%3Cscript`; correlate with a
  response body containing the same raw tag.
- **Network signature:** the reflected payload appears verbatim in the HTML
  response body, not only in the request.
- **Host artifact:** compare the rendered response with an encoded control;
  source review finds string interpolation into an HTML template.

The reliable signal is the raw markup in the response. A request containing
`<script` alone is not a finding: the patched target receives the same request
and returns escaped text.
