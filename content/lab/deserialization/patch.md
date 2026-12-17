# Patch

The vulnerable handler accepts a general object stream:

```python
document = pickle.loads(decoded)
```

The patched handler uses a data format with no executable hook and validates
the fields:

```python
document = json.loads(raw.decode("utf-8"))
if not isinstance(document, dict) or set(document) - {"label", "value"}:
    raise ValueError("unexpected fields")
```

If a binary format is required, use a schema-first decoder with explicit types
and no arbitrary class resolution. Re-run the exploit against the patched
control: the pickle body is rejected with 400, the marker is absent and `/`
stays healthy.
