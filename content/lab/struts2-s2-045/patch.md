# Patch

Struts 2.3.32 stops evaluating the multipart parser error message as OGNL and
hardens the multipart handler. Upgrade to a supported Struts release and
remove OGNL evaluation from error paths.

Re-run the exploit against the patched control: the header is rejected without
running the expression, the marker is absent and the target stays healthy.
