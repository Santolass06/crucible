import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VARIANT = os.environ.get("VARIANT", "vulnerable")
DOCUMENTS = {
    "1": {"owner": "alice", "body": "public onboarding notes", "marker": "NONE"},
    "2": {"owner": "bob", "body": "private financial plan", "marker": "CRUCIBLE_IDOR_SECRET"},
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path != "/documents":
            self.reply(200, "text/html; charset=utf-8", "Document portal ready")
            return
        user = self.headers.get("X-User", "").strip()
        if user not in ("alice", "bob"):
            self.reply(401, "application/json", json.dumps({"error": "unauthenticated"}))
            return
        document_id = parse_qs(parsed.query).get("id", [""])[0]
        document = DOCUMENTS.get(document_id)
        if document is None:
            self.reply(404, "application/json", json.dumps({"error": "not found"}))
            return
        if VARIANT == "patched" and document["owner"] != user:
            self.reply(403, "application/json", json.dumps({"error": "forbidden"}))
            return
        self.reply(200, "application/json", json.dumps({"owner": document["owner"], "body": document["body"], "marker": document["marker"]}))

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
