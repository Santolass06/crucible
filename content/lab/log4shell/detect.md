# Detection

- **Log signature:** `${jndi:` in request headers, URL parameters or application
  logs; an LDAP/RMI connection from the JVM to an unexpected host.
- **Network signature:** outbound LDAP (389/1389) or RMI from the Solr process
  inside the lab network; DNS lookups for attacker-controlled names.
- **Host artifact:** `JndiLookup` loading in the classpath, a new class loaded
  from a remote reference, or `log4j-core` version below 2.17.1.

The reliable signal is the outbound lookup from the JVM. A request containing
`${jndi:` is only a hint until the target actually resolves it; the patched
control receives the same request and does not call back.
