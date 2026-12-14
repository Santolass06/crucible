#!/usr/bin/env python3
"""Local Hikvision-shaped fixture for manual Home Audit proof runs.

It is intentionally small and stdlib-only. It binds one explicit address and
serves only the routes used by the curated Hikvision check. It is not a
general-purpose vulnerable service.
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BODY_INFO = (
    "<DeviceInfo><deviceName>Crucible Fixture</deviceName>"
    "<deviceID>fixture</deviceID><model>DS-2CD2032-I</model>"
    "<serialNumber>FIXTURE</serialNumber><firmwareVersion>V5.4.0</firmwareVersion>"
    "</DeviceInfo>"
)
BODY_HOME = (
    "<html><head><title>Hikvision Camera</title></head>"
    "<body><h1>Hikvision camera fixture</h1></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send_body(self, status, content_type, body, extra=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self.send_body(200, "text/html", BODY_HOME)
            return
        if self.path == "/system/deviceInfo":
            self.send_body(
                401,
                "text/plain",
                "Unauthorized",
                {
                    "Server": "App-webs/",
                    "WWW-Authenticate": 'Digest realm="IP Camera", nonce="crucible"',
                },
            )
            return
        if self.path.startswith("/system/deviceInfo?auth="):
            self.send_body(200, "application/xml", BODY_INFO, {"Server": "App-webs/"})
            return
        self.send_body(404, "text/plain", "Not found")

    def log_message(self, *_args):
        return


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"fixture on http://{host}:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
