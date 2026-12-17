# Patch

Next.js 15.2.3 removes the client-controlled subrequest header before routing.
The vulnerable request is a plain GET with:

```text
x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware
```

The patched control redirects to `/login` and never renders the admin page.
The durable fix is defense in depth: check the session in the page or API
handler as well, and strip internal headers at the edge.
