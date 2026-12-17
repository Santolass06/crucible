import base64
import json
import os
import pickle
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VARIANT = os.environ.get("VARIANT", "vulnerable")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.reply(200, "text/html; charset=utf-8", "Import target ready")

    def do_POST(self):
        if not self.path.startswith("/import"):
            self.reply(404, "application/json", json.dumps({"error": "not found"}))
            return
        length = min(int(self.headers.get("Content-Length", "0")), 8192)
        raw = self.rfile.read(length)
        try:
            if VARIANT == "patched":
                document = json.loads(raw.decode("utf-8"))
                if not isinstance(document, dict) or set(document) - {"label", "value"}:
                    raise ValueError("unexpected fields")
            else:
                decoded = base64.b64decode(raw, validate=True)
                document = pickle.loads(decoded)
                if not isinstance(document, dict):
                    raise ValueError("expected object")
            self.reply(200, "application/json", json.dumps({"imported": document}, sort_keys=True))
        except Exception as error:
            self.reply(400, "application/json", json.dumps({"error": type(error).__name__}))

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
