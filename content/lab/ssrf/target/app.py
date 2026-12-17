import ipaddress
import json
import os
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
import urllib.request

VARIANT = os.environ.get("VARIANT", "vulnerable")


def blocked(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return True
    return ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/internal/metadata":
            payload = json.dumps({"secret": "CRUCIBLE_SSRF_SECRET"})
            self.reply(200, "application/json", payload)
            return
        if parsed.path != "/fetch":
            self.reply(200, "text/html; charset=utf-8", "Fetch target ready")
            return
        raw_url = parse_qs(parsed.query).get("url", [""])[0]
        target = urlparse(raw_url)
        if target.scheme not in ("http", "https") or not target.hostname:
            self.reply(400, "text/plain; charset=utf-8", "invalid url")
            return
        if VARIANT == "patched":
            try:
                address = socket.gethostbyname(target.hostname)
            except OSError:
                self.reply(400, "text/plain; charset=utf-8", "unresolvable host")
                return
            if blocked(address):
                self.reply(400, "text/plain; charset=utf-8", "private destination refused")
                return
        try:
            with urllib.request.urlopen(raw_url, timeout=3) as upstream:
                body = upstream.read(65536).decode("utf-8", "replace")
                status = upstream.status
            self.reply(200, "text/plain; charset=utf-8", body)
        except Exception as error:
            self.reply(502, "text/plain; charset=utf-8", f"fetch failed: {type(error).__name__}")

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
