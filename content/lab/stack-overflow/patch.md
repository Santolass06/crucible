# Patch

The vulnerable copy trusts the line length:

```c
strcpy(state.name, input);
```

The patched handler copies at most `sizeof(name) - 1` bytes, terminates the
string and resets the role:

```c
strncpy(state.name, input, sizeof(state.name) - 1);
state.name[sizeof(state.name) - 1] = '\0';
state.role = 0;
```

The fix is a bound on the destination object, not a longer input filter. A
truncated name can still be long; what matters is that the write cannot cross
the array boundary. The patched control returns the normal response and the
marker is absent for the same 36-byte request.
