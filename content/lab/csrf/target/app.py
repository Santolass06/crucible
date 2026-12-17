import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

VARIANT = os.environ.get("VARIANT", "vulnerable")
TOKEN = "crucible-csrf-token"
STATE = {"balance": 100}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/account"):
            token_line = f"<input type=hidden name=csrf value={TOKEN}>" if VARIANT == "patched" else ""
            body = (
                f"<html><body><p>Balance: {STATE['balance']}</p>"
                f"<form method=post action=/transfer>{token_line}"
                "<input name=to value=''></form></body></html>"
            )
            self.reply(200, "text/html; charset=utf-8", body)
            return
        self.reply(200, "text/plain; charset=utf-8", "Account target ready")

    def do_POST(self):
        if not self.path.startswith("/transfer"):
            self.reply(404, "text/plain; charset=utf-8", "not found")
            return
        if VARIANT == "patched" and self.headers.get("X-CSRF-Token") != TOKEN:
            self.reply(403, "application/json", json.dumps({"status": "forbidden"}))
            return
        length = min(int(self.headers.get("Content-Length", "0")), 2048)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = parse_qs(raw)
        amount_text = form.get("amount", ["0"])[0]
        try:
            amount = max(0, min(int(amount_text), 1000))
        except ValueError:
            amount = 0
        STATE["balance"] -= amount
        self.reply(200, "application/json", json.dumps({"status": "transferred", "balance": STATE["balance"]}))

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
