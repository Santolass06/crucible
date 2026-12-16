# Shellshock

The target is Bash 4.3 behind an Apache CGI script. The script passes request
headers into the environment; Bash imports values that look like function
definitions and executes the trailing command before the CGI script starts.
The lesson is timeless: the environment is an input channel, and a shell that
parses it is a parser with side effects.

The vulnerable image is pinned by digest. The patched control is Bash 5.2 in
a Debian CGI image; no pinned patched image is published in the catalog, so
`patch.md` records the rebuild recipe and the Lab page refuses patched start
until that image exists. Time: about 30 minutes. Destructive: execution inside
the disposable target only.
