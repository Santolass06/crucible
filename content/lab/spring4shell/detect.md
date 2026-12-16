# Detection

- **Log signature:** request parameters containing `class.module.classLoader`
  or `AccessLogValve` fields; Tomcat access log configuration changes.
- **Network signature:** a POST to a Spring MVC endpoint with nested
  classloader parameters followed by a request for a newly created `.jsp`.
- **Host artifact:** a new `.jsp` under `webapps/`, a changed `server.xml` or
  AccessLogValve pattern, and the request's 200 response from that JSP.

The reliable signal is the new JSP plus the classloader parameter in the same
window. The patched control receives the request and neither the file nor the
response appears.
