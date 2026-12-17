# Patch

The vulnerable endpoint checks authentication only:

```python
STATE["balance"] -= amount
```

The patched endpoint requires the anti-forgery token on every state-changing
request:

```python
if self.headers.get("X-CSRF-Token") != TOKEN:
    self.reply(403, "application/json", json.dumps({"status": "forbidden"}))
    return
```

In a real application issue a fresh random token per session, store it server
side, compare in constant time, and set `SameSite=Lax` or `Strict` on the
session cookie. Re-run the exploit against the patched control: it returns 403
and the marker is absent while `/account` stays healthy.
