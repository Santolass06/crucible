# Detection

- **Log signature:** CLI requests with `@/var/jenkins_home/...` arguments and
  error messages containing file contents.
- **Network signature:** HTTP requests to `/cli` with `@`-prefixed arguments
  from an unauthenticated client; `jenkins-cli.jar` downloads from unexpected
  sources.
- **Host artifact:** reads of `secret.key`, `credentials.xml` or agent secret
  files; Jenkins version below 2.442/LTS 2.426.3.

The reliable signal is file content echoed in an unauthenticated CLI error.
A normal CLI request with a `@` literal in a message is not enough.
