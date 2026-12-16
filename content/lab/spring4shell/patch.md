# Patch

Spring 5.3.18 and 5.2.20 disallow binding to `class.*`, `Class.*`, `module.*`
and related classloader properties. That is a fix at the binder layer, not a
WAF rule on one spelling of `class.module`.

The vulnerable image is `vulhub/spring-webmvc:5.3.17`. A patched control can
be rebuilt from the same WAR with Spring Framework 5.3.18 (or a later 5.3.x)
deployed on the same Tomcat/JDK combination, then pinned by digest. The lab
refuses to start a patched session until a pinned patched image or a locally
built one is available; it never silently pulls or runs an unpinned tag.

Re-run the same request against the patched control: the binder rejects the
classloader property, no JSP is written, and `/helloworld` stays healthy.
