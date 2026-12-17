# Deserialization

The target accepts an import payload on `POST /import`. The vulnerable build
base64-decodes it and calls `pickle.loads`, a general object decoder whose
classes can define behaviour on load. The patched build accepts only strict
JSON with two allowed fields.

The lab exploit sends a benign data-only pickle carrying a marker, so the
lesson is the unsafe decoder path rather than a destructive gadget chain.
Time: 45 minutes. Destructive: none; the marker payload only returns a dict.
