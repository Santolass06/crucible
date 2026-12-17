# CSRF

The target is a tiny account page with a balance and a transfer endpoint. The
vulnerable build honours `POST /transfer` whenever the browser sends it, so
another site can submit a form on the victim's behalf. The patched build
requires an `X-CSRF-Token` header that matches the session token returned in
the form.

The lab exploit plays the cross-site page: it posts a transfer with the user's
implicit browser state and no token. Time: about 30 minutes. Destructive: none;
the target is local and disposable and the balance resets with the container.
