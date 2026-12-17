# Patch

The vulnerable handler forwards the attacker URL unchanged:

```python
with urllib.request.urlopen(raw_url, timeout=3) as upstream:
    body = upstream.read(65536).decode("utf-8", "replace")
```

The patched handler resolves the host and refuses non-public addresses before
connecting:

```python
if blocked(address):
    self.reply(400, "text/plain; charset=utf-8", "private destination refused")
    return
```

Production fixes combine an allowlist of destinations with egress filtering
and redirect disabling; resolving once and connecting by IP avoids DNS
rebinding. Re-run the exploit against the patched control: it returns 400 and
the marker is absent while `/` stays healthy.
