# Detection

- **Log signature:** import requests carrying base64 or binary blobs with
  `pickle`, `rO0AB` Java serialization headers or type metadata.
- **Network signature:** large opaque POST bodies sent to import endpoints.
- **Host artifact:** use of `pickle.loads`, `ObjectInputStream`, `yaml.load`
  without `SafeLoader`, or JSON polymorphic type claims on untrusted input.

The reliable signal is untrusted bytes reaching a general object decoder; a
malformed request returning 400 alone is not proof.
