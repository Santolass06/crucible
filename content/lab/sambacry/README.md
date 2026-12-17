# SambaCry

The target is the pinned Samba 4.6.3 image with a writable share. An attacker
uploads a shared object through SMB, then requests the uploaded file as a
module path so smbd loads it with dlopen. The patched control is Samba 4.6.4
or later, which only loads modules from the configured modules directory; see
`patch.md` for the build recipe.

The lesson is file upload plus dynamic loading equals code execution. Time:
about 60 minutes. Destructive: execution inside the target only. SMB stays
inside the internal lab network and is never published on the host.
