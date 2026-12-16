# Patch

Log4j 2.16 removed message lookups and disabled JNDI by default; 2.17.0 fixed
recursive lookups; 2.17.1 restricted protocols and localhost. The lab's patched
control uses Solr 8.11.1, which moves the bundled Log4j line past the lookup
bug.

The operational control is egress: a Java process should not be able to open
arbitrary LDAP/RMI/DNS connections. The lab's internal network shows why that
control matters: the callback is the only outbound path the exploit needs.

Rebuild or pin a fixed Solr image (`solr:8.11.1` or later), start it as the
patched control, and re-run the exploit: the target stays healthy and the
callback marker is absent. If an image is unavailable locally, review and
approve the pinned digest in the Lab page first; start never pulls silently.
