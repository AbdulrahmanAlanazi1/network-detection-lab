"""A small shop website that the lab attacks.

It has login, search and file pages. The search page contains ONE deliberate
flaw: SQL injection. Never run this outside the lab network.

All accounts, passwords and products are fake.
"""

import argparse
import html
import sqlite3
import ssl
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

USERS = [("alice", "lab-alice-pass"), ("bob", "lab-bob-pass")]
PRODUCTS = [
    ("union jack mug", "7.50"),
    ("select roast coffee", "5.20"),
    ("desk lamp", "18.00"),
    ("notebook", "2.75"),
]
FILES = {
    "welcome.txt": "Welcome to the lab shop.\n",
    "opening-hours.txt": "Monday to Friday, 9 to 5.\n",
    "returns.txt": "Return any item within 30 days.\n",
}
MAX_BODY = 4096


def create_database(path):
    """Fill a new SQLite file with the fake users and products."""
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE users (username TEXT, password TEXT)")
        db.execute("CREATE TABLE products (name TEXT, price TEXT)")
        db.executemany("INSERT INTO users VALUES (?, ?)", USERS)
        db.executemany("INSERT INTO products VALUES (?, ?)", PRODUCTS)
    db.close()


def query(path, sql, values=()):
    """Run one query. Read-only, so an injection can read data but not change it."""
    db = sqlite3.connect(f"{Path(path).as_uri()}?mode=ro", uri=True)
    try:
        return db.execute(sql, values).fetchall()
    finally:
        db.close()


def check_login(path, username, password):
    """Safe: the ? placeholders keep user input separate from the SQL."""
    sql = "SELECT 1 FROM users WHERE username = ? AND password = ?"
    return bool(query(path, sql, (username, password)))


def search_products(path, text):
    """DELIBERATELY UNSAFE: user input is pasted straight into the SQL."""
    sql = f"SELECT name, price FROM products WHERE name LIKE '%{text}%'"
    return query(path, sql)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30  # close idle connections

    def reply(self, status, body, content_type="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            self.reply(200, "<h1>Lab shop</h1><a href='/search'>Search</a>")
        elif url.path == "/health":
            self.reply(200, "ok\n", "text/plain")
        elif url.path == "/login":
            self.reply(
                200,
                "<form method='post'><input name='username'>"
                "<input name='password' type='password'><button>Log in</button></form>",
            )
        elif url.path == "/search":
            self.search(parse_qs(url.query).get("q", [""])[0])
        elif url.path.startswith("/files/"):
            # A fixed dictionary, so no path can reach the real file system.
            content = FILES.get(unquote(url.path.removeprefix("/files/")))
            if content is None:
                self.reply(404, "<h1>Not found</h1>")
            else:
                self.reply(200, content, "text/plain")
        else:
            self.reply(404, "<h1>Not found</h1>")

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            self.close_connection = True
            self.reply(400, "<h1>Bad request</h1>")
            return
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if urlsplit(self.path).path != "/login":
            self.reply(404, "<h1>Not found</h1>")
            return
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]
        if check_login(self.server.database, username, password):
            self.reply(200, "<h1>Logged in</h1>")
        else:
            self.reply(401, "<h1>Wrong username or password</h1>")

    def search(self, text):
        try:
            rows = search_products(self.server.database, text)
        except sqlite3.Error:
            self.reply(500, "<h1>Database error</h1>")
            return
        items = "".join(
            f"<li>{html.escape(str(name))}: {html.escape(str(price))}</li>" for name, price in rows
        )
        self.reply(200, f"<h1>Results</h1><ul>{items}</ul>")


def make_server(address, port, database, tls_cert=None, tls_key=None):
    server = ThreadingHTTPServer((address, port), Handler)
    server.database = database
    if tls_cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(tls_cert), keyfile=str(tls_key or tls_cert))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", required=True, help="address to listen on")
    parser.add_argument("--port", type=int, default=80)
    parser.add_argument("--cert", help="optional PEM certificate to serve over HTTPS")
    parser.add_argument("--key", help="optional PEM private key for --cert")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        database = Path(folder) / "shop.db"
        create_database(database)
        make_server(args.address, args.port, database, args.cert, args.key).serve_forever()


if __name__ == "__main__":
    main()
