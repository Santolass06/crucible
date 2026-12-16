# Log4Shell

Solr 8.11.0 bundles a vulnerable Log4j. The lab sends a `${jndi:ldap://...}`
lookup in a logged header and observes the JVM connecting back to a listener in
the attacker container on the lab network. The lesson is not the magic string:
a logger that evaluates lookup syntax turns untrusted input into a network
fetch and a class-loading path.

The vulnerable image is pinned by digest; the patched control is Solr 8.11.1,
which ships the fixed Log4j line. Time: about 60 minutes. Destructive:
execution inside the disposable target only; the warning is shown in the Lab
catalog. Start the target, run the exploit from the attacker container, then
run the patched control and confirm the callback marker is absent.
