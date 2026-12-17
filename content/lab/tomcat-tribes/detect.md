# Detection

- **Log signature:** plaintext Tribes frames on port 4000,
  `EncryptInterceptor` decryption exceptions followed by deserialization, or
  `ObjectInputStream` errors on cluster traffic.
- **Network signature:** unencrypted frames sent to the cluster receiver port.
- **Host artifact:** Tomcat 9.0.116/10.1.53/11.0.20 and an enabled
  EncryptInterceptor on cluster channels.

The reliable signal is a plaintext cluster frame processed by the receiver.
