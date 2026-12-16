# SQL injection

The target exposes `/user?id=1` backed by SQLite. The vulnerable build builds
the query with string formatting; the patched build binds the id as a parameter
and only accepts an integer.

The vulnerable lookup accepts a `UNION SELECT` payload that returns a marker
string from the database expression. The patched target parses the id as an
integer first and binds it, so the same payload is rejected and the marker is
absent. The lesson is that SQL text and data must travel through different
channels even when the input looks like a number.

Time: about 35 minutes. Destructive: none. The target is local and disposable;
no real device is contacted. Run the vulnerable target and exploit, then the
patched control and the same exploit.
