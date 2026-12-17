# Tomcat partial PUT

The target configures Tomcat's DefaultServlet as writable and enables the
file-backed PersistentManager. The vulnerable build uses Tomcat 9.0.97, where
a partial `PUT` with `Content-Range` can stage a temp file whose name is path-
equivalent to a serialized session file. The patched build uses 9.0.99, which
randomises partial-upload temp names and validates the path.

The lesson is path equivalence plus deserialization: two names for the same
file, and a sink that deserializes it. Time: about 75 minutes. Destructive:
execution inside the target container only.
