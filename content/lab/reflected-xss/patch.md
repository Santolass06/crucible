# Patch

The vulnerable handler interpolates the query directly:

```python
body = f"<p>Results for {query}</p>"
```

The patched handler encodes the value for HTML body context before the
template is rendered:

```python
body = f"<p>Results for {html.escape(query)}</p>"
```

The fix is at the output sink, not a substring blocklist on the input. A
blocklist rejects one spelling of a payload while leaving event handlers,
attribute contexts and encoding tricks open. Escaping matches the HTML parser
that will consume the value.

Re-run the same exploit against the patched control: the response contains
`&lt;script&gt;` and the raw marker is absent, while `/` still returns 200.
