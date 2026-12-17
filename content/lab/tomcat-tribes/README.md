# Tomcat Tribes fail-open deserialization

The target configures a Tomcat cluster with the Tribes receiver on internal
port 4000 and the EncryptInterceptor. The vulnerable build uses Tomcat
9.0.116, where the interceptor catches a decryption failure and forwards the
plaintext frame to the cluster deserialization sink. The patched build uses
9.0.117, which rethrows and drops the frame.

The lesson is fail-open error handling and security fixes that regress. Time:
about 75 minutes. Destructive: execution inside the target container only.
Port 4000 stays inside the internal lab network.
