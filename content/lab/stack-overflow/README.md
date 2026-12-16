# Stack overflow

The target is a tiny C TCP service. It stores a display name in a stack struct:

```c
struct session { char name[32]; int role; };
```

The vulnerable build uses `strcpy` into `name`, so a line longer than 32 bytes
overwrites the adjacent `role` field on the same stack frame. The service
returns the marker only when `role` equals `0x1337`. The patched build bounds
the copy and clears `role`.

This is a controlled teaching target: no control-flow hijack, no ASLR guesswork
and no shell on the host. It shows the concrete consequence of a missing
bounds check: data written past one object changed another object's state.

Time: about 45 minutes. Destructive: none. The target is local and disposable;
no real device is contacted. The target image is a static binary built from
`target/server.c` and runs in an empty root filesystem.
