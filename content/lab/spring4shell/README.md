# Spring4Shell

The target is a Spring MVC WAR deployed on Tomcat with JDK 11, the exact
precondition for CVE-2022-22965. Spring's `WebDataBinder` walks nested bean
properties; `class.module.classLoader.resources.context.parent.pipeline.first`
reaches Tomcat's AccessLogValve. A crafted POST changes the access-log pattern
and suffix, and the next request writes a JSP webshell into the webroot.

The lesson is a framework trust boundary: JavaBeans introspection made the
classloader reachable from request parameters. Time: about 75 minutes.
Destructive: execution inside the disposable target only. The patched control
is Spring Framework 5.3.18/5.2.20 with the `class.*`/`module.*` binding fix;
the pinned patched image is not published, so `patch.md` records the rebuild
recipe and the Lab page refuses patched start until that image exists.
