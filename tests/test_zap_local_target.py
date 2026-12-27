"""Local ZAP fixture target binding and response header tests."""

from __future__ import annotations

import http.client
import threading
from urllib.request import urlopen

import pytest

from tools.zap_local_target import (
    COOKIE_HEADER,
    HOME_PAGE,
    HOST,
    LOGIN_PAGE,
    PORT,
    PRODUCT_HEADER,
    SERVER_HEADER,
    LocalFixtureServer,
    page_for,
)


def test_local_target_binds_only_to_loopback_port_8000():
    with pytest.raises(ValueError):
        LocalFixtureServer("0.0.0.0", PORT)
    with pytest.raises(ValueError):
        LocalFixtureServer(HOST, 8001)
    with LocalFixtureServer() as server:
        assert server.server_address == (HOST, PORT)


def test_local_target_serves_weak_headers_and_safe_escaped_search():
    with LocalFixtureServer() as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urlopen(f"http://{HOST}:{PORT}/", timeout=5) as response:
                body = response.read().decode("utf-8")
                assert response.status == 200
                assert response.headers["Server"] == SERVER_HEADER
                assert response.headers["X-Powered-By"] == PRODUCT_HEADER
                assert response.headers["Set-Cookie"] == COOKIE_HEADER
                assert "Content-Security-Policy" not in response.headers
                assert "X-Frame-Options" not in response.headers
                assert "X-Content-Type-Options" not in response.headers
                assert body == HOME_PAGE
            with urlopen(f"http://{HOST}:{PORT}/login", timeout=5) as response:
                assert response.read().decode("utf-8") == LOGIN_PAGE
            with urlopen(f"http://{HOST}:{PORT}/search?q=%3Cscript%3E", timeout=5) as response:
                assert "&lt;script&gt;" in response.read().decode("utf-8")
            conn = http.client.HTTPConnection(HOST, PORT, timeout=5)
            try:
                conn.request("GET", "/", headers={"Host": "example.com"})
                foreign = conn.getresponse()
                assert foreign.status == 400
            finally:
                conn.close()
        finally:
            server.shutdown()
            thread.join(timeout=5)


def test_local_target_escapes_query_text():
    assert "<script>" not in page_for("/search", "q=%3Cscript%3E")
    assert "&lt;script&gt;" in page_for("/search", "q=%3Cscript%3E")
