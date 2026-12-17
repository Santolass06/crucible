# Patch

The vulnerable lookup returns any document for any authenticated user:

```python
document = DOCUMENTS.get(document_id)
```

The patched lookup enforces ownership before returning bytes:

```python
if document["owner"] != user:
    self.reply(403, "application/json", json.dumps({"error": "forbidden"}))
    return
```

Real systems should scope the database query itself by owner or tenant, not
filter in the template. Re-run the exploit against the patched control: alice
receiving document 2 gets 403, the marker is absent and `/` stays healthy.
