# Detection

- **Log signature:** `PUT` requests with a `Content-Range` header to a `.session`
  or dotted path, followed by a restart or session lookup.
- **Network signature:** partial uploads whose path maps onto the session work
  directory.
- **Host artifact:** `readonly=false` in web.xml, PersistentManager FileStore in
  context.xml, and new files under `work/`.

The reliable signal is a partial upload landing in the session store path.
