# WordPress wp2shell

The target builds a single-container WordPress appliance from a pinned Debian
base and downloads WordPress 6.9.4. A nested REST batch request misaligns
route matching and validation, and `author__not_in` reaches `WP_Query` as SQL,
letting an attacker create an administrator. The patched build uses 6.9.5,
which fixes route alignment and the SQL injection.

The lesson is that batching creates confused-deputy bugs and a CMS REST API is
a large attack surface. Time: about 75 minutes. Destructive: integrity impact
inside the disposable target only; reset recreates the database.
