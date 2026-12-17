import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VARIANT = os.environ.get("VARIANT", "vulnerable")
PAGE = """<!doctype html>
<html><body><h1>Profile</h1><div id="out"></div><script src="/app.js"></script></body></html>
"""
SAFE_SINK = "document.getElementById('out').textContent = value;"
DANGEROUS_SINK = "document.getElementById('out').innerHTML = value;"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/app.js"):
            sink = DANGEROUS_SINK if VARIANT != "patched" else SAFE_SINK
            body = (
                "const value = decodeURIComponent(location.hash.slice(1));"
                + sink
            )
            self.reply(200, "application/javascript; charset=utf-8", body)
            return
        self.reply(200, "text/html; charset=utf-8", PAGE)

    def reply(self, status, content_type, body):
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
