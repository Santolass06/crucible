# Patch

The vulnerable renderer interpolates the stored message:

```python
rendered.append(f"<li>{message}</li>")
```

The patched renderer encodes for HTML body context at the sink:

```python
rendered.append(f"<li>{html.escape(message)}</li>")
```

The fix is applied on read, so already-stored messages are also safe. Re-run
the exploit against the patched control: the script tag is escaped, the marker
is absent, and `/` still returns 200.
