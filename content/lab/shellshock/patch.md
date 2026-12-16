# Patch

Bash 4.3 patch 25 and later reject function definitions with trailing
commands after the function body. The vendor fix changes the parser; a header
sanitizer that blocks one spelling of `() { :; };` is only a mitigation.

Build the patched control from a current Debian image with Bash 5.2 and the
same CGI script, pin the resulting image by digest, and start it as the
patched control. Re-run the same request: the marker is absent and the CGI
endpoint stays healthy.
