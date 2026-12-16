# Patch

The vulnerable code interpolates input into SQL:

```python
cursor.execute(f"SELECT name FROM users WHERE id = '{user_id}'")
```

The patched code validates the shape of the id and binds it:

```python
if not user_id.isdigit():
    return bad_request()
cursor.execute("SELECT name FROM users WHERE id = ?", (user_id,))
```

Parameter binding tells the database engine where the boundary between SQL
text and value lies. String escaping or a quote blocklist does not; different
SQL dialects and encodings have repeatedly defeated both.

Re-run the same exploit against the patched control: the request returns 400
and the marker is absent, while `/` remains healthy.
