import html
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

VARIANT = os.environ.get("VARIANT", "vulnerable")
LOCK = threading.Lock()
MESSAGES = []


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        with LOCK:
            entries = list(MESSAGES)
        rendered = []
        for message in entries:
            value = html.escape(message) if VARIANT == "patched" else message
            rendered.append(f"<li>{value}</li>")
        body = "<html><body><h1>Guestbook</h1><ul>" + "".join(rendered) + "</ul></body></html>"
        self.reply(200, body)

    def do_POST(self):
        length = min(int(self.headers.get("Content-Length", "0")), 4096)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        message = parse_qs(raw).get("message", [""])[0][:512]
        with LOCK:
            MESSAGES.append(message)
        self.reply(200, "stored")

    def reply(self, status, body):
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
