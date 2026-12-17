# Patch

Tomcat 9.0.99 changes partial PUT staging to use unpredictable temp names and
rejects writes whose path does not remain under the intended upload location.
The lab's patched control is the pinned 9.0.99 image with the same config.

Operationally, do not enable a writable DefaultServlet and do not enable
PersistentManager file stores on an internet-facing app. Re-run the exploit
against the patched control: the staged session file is not loaded, the marker
is absent and the target is healthy.
