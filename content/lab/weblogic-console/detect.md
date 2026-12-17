# Detection

- **Log signature:** `/console/css/%252e%252e%252f` or double-encoded `../`
  paths reaching `console.portal` without a session.
- **Network signature:** 200 responses from console.portal without a JSESSIONID.
- **Host artifact:** WebLogic versions without the October 2020/January 2021
  CPU, and new WAR deployments in the domain logs.

The reliable signal is an authenticated console page rendered without a
session.
