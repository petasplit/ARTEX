"""Real Chromium test: unapproved WebSockets never reach a local TCP listener.

No outside servers, credentials or third-party browser challenges are used.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socketserver
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from crawl import _fresh_context
from model import new_ledger, validate_plan


class Listener(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.counter_lock:
            self.server.accepted += 1
        self.request.settimeout(2)
        try:
            self.request.recv(1024)
        except OSError:
            pass


class PageFixture(BaseHTTPRequestHandler):
    ws_port = 0

    def log_message(self, *_):
        pass

    def do_GET(self):
        page = (f'<html><script>'
                f'window.attempted = true;'
                f'window.ws = new WebSocket("ws://127.0.0.1:{self.ws_port}/unapproved");'
                f'window.ws.onclose = () => window.closed = true;'
                f'</script><div id="marker">Ready</div></html>')
        body = page.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class WebSocketBrowserSmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.socket = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Listener)
        cls.socket.daemon_threads = True
        cls.socket.accepted = 0
        cls.socket.counter_lock = threading.Lock()
        PageFixture.ws_port = cls.socket.server_address[1]
        cls.http = ThreadingHTTPServer(("127.0.0.1", 0), PageFixture)
        cls.origin = f"http://127.0.0.1:{cls.http.server_port}"
        cls.threads = []
        for server in (cls.socket, cls.http):
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            cls.threads.append(thread)

    @classmethod
    def tearDownClass(cls):
        for server in (cls.http, cls.socket):
            server.shutdown()
            server.server_close()
        for thread in cls.threads:
            thread.join(timeout=3)

    def test_default_websocket_route_blocks_unapproved_network_connection(self):
        from playwright.sync_api import sync_playwright
        plan = {
            "base_url": self.origin,
            "allowed_origins": [self.origin],
            "roles": [{
                "id": "member", "login_url": "/",
                "username_selector": "#marker",
                "password_selector": "#marker",
                "submit_selector": "#marker",
                "authenticated_selector": "#marker",
                "username_env": "ARTEX_TEST_T42_USER",
                "password_env": "ARTEX_TEST_T42_PASS",
            }],
            "protected_paths": ["/"],
            "max_requests": 25,
        }
        ledger = new_ledger(validate_plan(plan))
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context, page = _fresh_context(browser, ledger, 10000)
            try:
                page.goto(self.origin, wait_until="domcontentloaded", timeout=10000)
                self.assertTrue(page.evaluate("window.attempted"))
                page.wait_for_timeout(500)
            finally:
                context.close()
                browser.close()
        self.assertEqual(self.socket.accepted, 0,
                         "unapproved WebSocket reached a live TCP listener")
        self.assertGreaterEqual(ledger.requests, 1)


if __name__ == "__main__":
    unittest.main()
