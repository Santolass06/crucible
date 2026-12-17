# Patch

WordPress 6.9.5 aligns batch route validation with dispatch and parameterizes
the author filter. The patched control uses the same Containerfile with
`WP_VERSION=6.9.5`; the manifest pins the Debian base and both build args.

Disable the batch endpoint if unused and upgrade. Re-run the exploit against
the patched control: the batch request returns an error, no admin is created,
the marker is absent and `/wp-login.php` stays healthy.
