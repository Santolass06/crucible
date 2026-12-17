# Struts2 S2-045

The target is the pinned Struts 2.3.30 showcase image. A malformed
`Content-Type` header makes the Jakarta multipart parser throw; the exception
message includes attacker text that is evaluated as OGNL. The patched control
is the pinned 2.3.32 showcase image, where the exception text is not evaluated.

The lesson is that expression languages are code and error paths are reachable.
Time: about 45 minutes. Destructive: execution inside the target only.
