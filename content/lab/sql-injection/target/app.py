import os
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VARIANT = os.environ.get("VARIANT", "vulnerable")
DATABASE = sqlite3.connect(":memory:", check_same_thread=False)
DATABASE.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
DATABASE.executemany("INSERT INTO users (id, name) VALUES (?, ?)", [(1, "alice"), (2, "bob")])
DATABASE.commit()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path != "/user":
            self.reply(200, "User directory ready")
            return
        user_id = parse_qs(parsed.query).get("id", [""])[0]
        if VARIANT == "patched":
            if not user_id.isdigit() or len(user_id) > 8:
                self.reply(400, "invalid user id")
                return
            row = DATABASE.execute("SELECT name FROM users WHERE id = ?", (user_id,)).fetchone()
        else:
            try:
                row = DATABASE.execute(f"SELECT name FROM users WHERE id = '{user_id}'").fetchone()
            except sqlite3.Error as error:
                self.reply(500, f"query error: {error}")
                return
        if row is None:
            self.reply(404, "not found")
            return
        self.reply(200, f"user: {row[0]}")

    def reply(self, status, body):
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
