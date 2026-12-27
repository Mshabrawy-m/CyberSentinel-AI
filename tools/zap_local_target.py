"""Local test fixture only, never deploy.

In-memory, deliberately weak HTTP target on 127.0.0.1:8000 for passive ZAP parser
validation. Contains no real credentials and serves no files or external resources.
"""

from __future__ import annotations

import html
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HOST = "127.0.0.1"
PORT = 8000
SERVER_HEADER = "Apache/2.2.8 (Ubuntu) PHP/5.2.4"
PRODUCT_HEADER = "PHP/5.2.4"
COOKIE_HEADER = "session=fixture-value; Path=/"
CDN_SCRIPT = '<script src="https://cdn.example.com/lib.js"></script>'
TODO_COMMENT = "<!-- TODO remove admin password -->"

HOME_PAGE = (
    "<!doctype html><html><head><title>Local ZAP fixture</title></head><body>"
    "<h1>Local ZAP fixture</h1>"
    '<a href="/login">Login</a> <a href="/search?q=fixture">Search</a> <a href="/about">About</a>'
    f"{CDN_SCRIPT}{TODO_COMMENT}</body></html>"
)
LOGIN_PAGE = (
    "<!doctype html><html><head><title>Login</title></head><body>"
    '<form action="/login" method="post">'
    '<input type="text" name="username">'
    '<input type="password" name="password">'
    '<button type="submit">Sign in</button></form>'
    f"{TODO_COMMENT}</body></html>"
)
ABOUT_PAGE = "<!doctype html><html><body><h1>About</h1><p>Fixture page.</p></body></html>"


def page_for(path: str, query: str) -> str:
    """Return an in-memory HTML page for a local fixture path."""
    if path == "/":
        return HOME_PAGE
    if path == "/login":
        return LOGIN_PAGE
    if path == "/about":
        return ABOUT_PAGE
    if path == "/search":
        term = parse_qs(query).get("q", [""])[0]
        return (
            "<!doctype html><html><body><h1>Search</h1>"
            f"<p>Results for: {html.escape(term)}</p></body></html>"
        )
    return "<!doctype html><html><body><h1>Not found</h1></body></html>"


class LocalFixtureHandler(BaseHTTPRequestHandler):
    """Serve weak-but-safe fixture responses without reading the filesystem."""

    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        expected_host = f"{HOST}:{PORT}"
        if self.headers.get("Host") not in {expected_host}:
            self.send_error(HTTPStatus.BAD_REQUEST, "Only the local fixture host is allowed")
            return
        body = page_for(parts.path, parts.query).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", COOKIE_HEADER)
        self.end_headers()
        self.wfile.write(body)

    def send_response(self, code: int, message: str | None = None) -> None:
        super().send_response(code, message)
        self.send_header("X-Powered-By", PRODUCT_HEADER)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def version_string(self) -> str:
        return SERVER_HEADER


class LocalFixtureServer(ThreadingHTTPServer):
    """Bind strictly to the loopback interface on port 8000."""

    allow_reuse_address = True

    def __init__(self, host: str = HOST, port: int = PORT) -> None:
        if host != HOST or port != PORT:
            raise ValueError("Local fixture server binds only to 127.0.0.1:8000")
        super().__init__((host, port), LocalFixtureHandler)


def main() -> None:
    """Run the local fixture server until interrupted."""
    with LocalFixtureServer() as server:
        print(f"Local ZAP fixture listening on http://{HOST}:{PORT}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
