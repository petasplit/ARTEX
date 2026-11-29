"""Local Chromium regression for an approved two-page test-account login.

No third-party providers, real user credentials, or remote security probes.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import sys
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from crawl import run


class MultiStepFixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def html(self, code: int, body: str):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location: str, cookie: str | None = None):
        self.send_response(303)
        self.send_header("Location", location)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def do_GET(self):
        if self.path == "/login":
            self.html(200, '<form method="post" action="/next">'
                      '<input id="email" name="email">'
                      '<button id="next" type="submit">Next</button>'
                      '</form>')
        elif self.path == "/password" and "test-step=ok" in self.headers.get("Cookie", ""):
            self.html(200, '<form method="post" action="/complete">'
                      '<input type="password" id="password" name="password">'
                      '<button id="submit" type="submit">Sign in</button>'
                      '</form>')
        elif self.path in ("/dashboard", "/account") and "test-session=ok" in self.headers.get("Cookie", ""):
            self.html(200, '<div id="account-menu">Authenticated</div>'
                      '<a href="/dashboard">Home</a>'
                      '<a href="/account">Account</a>')
        else:
            self.redirect("/login")

    def do_POST(self):
        count = min(int(self.headers.get("Content-Length", "0")), 1024)
        data = parse_qs(self.rfile.read(count).decode("utf-8"))
        if self.path == "/next":
            if data.get("email") == ["test-member@example.test"]:
                self.redirect("/password", "test-step=ok; HttpOnly; SameSite=Lax")
            else:
                self.html(403, "Unauthorized test user")
        elif self.path == "/complete":
            if ("test-step=ok" in self.headers.get("Cookie", "") and
                    data.get("password") == ["correct-test-password"]):
                self.redirect("/dashboard", "test-session=ok; HttpOnly; SameSite=Lax")
            else:
                self.html(403, "Invalid test password")
        else:
            self.html(404, "Not found")


class MultiPageAuthSmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), MultiStepFixture)
        cls.origin = f"http://127.0.0.1:{cls.server.server_port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=4)
        cls.server.server_close()

    def plan(self):
        return {
            "base_url": self.origin,
            "allowed_origins": [self.origin],
            "roles": [{
                "id": "member",
                "login_url": "/login",
                "username_selector": "#email",
                "password_selector": "#password",
                "submit_selector": "#submit",
                "authenticated_selector": "#account-menu",
                "username_env": "ARTEX_TEST_MULTISTEP_EMAIL",
                "password_env": "ARTEX_TEST_MULTISTEP_PASSWORD",
                "operator_approved_login_flow": True,
                "login_flow": [
                    {"action": "fill_username", "selector": "#email"},
                    {"action": "click", "selector": "#next"},
                    {"action": "wait_visible", "selector": "#password"},
                    {"action": "fill_password", "selector": "#password"},
                    {"action": "click", "selector": "#submit"},
                ],
            }],
            "seed_paths": ["/dashboard"],
            "protected_paths": ["/dashboard", "/account"],
            "max_pages_per_role": 5,
            "max_requests": 90,
            "min_delay_ms": 100,
            "navigation_timeout_ms": 10000,
        }

    def test_multistep_login_and_protected_route_coverage(self):
        keys = ("ARTEX_TEST_MULTISTEP_EMAIL", "ARTEX_TEST_MULTISTEP_PASSWORD")
        previous = {key: os.environ.get(key) for key in keys}
        os.environ[keys[0]] = "test-member@example.test"
        os.environ[keys[1]] = "correct-test-password"
        try:
            report = run(self.plan())
        finally:
            for key in keys:
                if previous[key] is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = previous[key]
        self.assertTrue(report["coverage_complete"], report["gaps"])
        self.assertEqual(report["sessions"][0]["state"], "authenticated")
        self.assertEqual(report["run_status"], "finished")
        self.assertEqual(len([x for x in report["routes"] if x["requires_auth"]]), 2)
        self.assertIsNone(report["secure_verdict"])

    def test_wrong_password_does_not_claim_authenticated_coverage(self):
        keys = ("ARTEX_TEST_MULTISTEP_EMAIL", "ARTEX_TEST_MULTISTEP_PASSWORD")
        previous = {key: os.environ.get(key) for key in keys}
        os.environ[keys[0]] = "test-member@example.test"
        os.environ[keys[1]] = "wrong-password"
        try:
            report = run(self.plan())
        finally:
            for key in keys:
                if previous[key] is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = previous[key]
        self.assertFalse(report["coverage_complete"])
        self.assertNotEqual(report["sessions"][0]["state"], "authenticated")
        self.assertTrue(any(g["kind"] == "login_unverified" for g in report["gaps"]))


if __name__ == "__main__":
    unittest.main()
