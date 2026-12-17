# Next.js middleware bypass

The target is a small Next.js application with an `/admin` page guarded only by
`middleware.js`. The vulnerable build runs Next.js 15.2.2, where a request can
supply the internal `x-middleware-subrequest` header and make the server skip
middleware; the patched build uses 15.2.3, which strips the header from
external requests.

The lesson is that an authorization check in a layer the client can convince
the server to skip is not an authorization check. Time: about 45 minutes.
Destructive: none; the exploit reads a page that is already in the target.
