# Detection

- **Log signature:** unauthenticated requests to
  `/webtools/control/ProgramExport` with `requirePasswordChange=Y`, or Groovy
  class loading.
- **Network signature:** POST requests to ProgramExport without a valid
  session cookie.
- **Host artifact:** OFBiz versions before 18.12.11 and unexpected `.groovy`
  files.

The reliable signal is the ProgramExport handler running without a session.
