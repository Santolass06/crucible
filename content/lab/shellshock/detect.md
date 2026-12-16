# Detection

- **Log signature:** headers containing `() {` or `() { :; };`; Apache error
  logs showing a CGI process spawning `/bin/sh` with command text in its
  environment.
- **Network signature:** a request to `/cgi-bin/` with a function-shaped
  `User-Agent`, `Referer` or `Cookie` header and a response containing command
  output.
- **Host artifact:** `BASH_FUNC_*` environment variables, Bash version below
  the patched 4.3 patch level, or CGI enabled on an untrusted boundary.

The reliable signal is command output in the CGI response. The patched control
receives the same header and runs only the CGI script.
