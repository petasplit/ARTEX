"""Real Playwright/Chromium smoke test against an isolated local test server.

No third-party websites, credentials or network targets. Requires Playwright
Python package and a locally installed Chromium browser.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import tempfile
from unittest.mock import patch
from pathlib import Path
import sys
import threading
import unittest
from urllib.parse import parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from crawl import run


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def respond(self, code: int, data: str, headers: dict | None = None):
        body = data.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/login":
            self.respond(200, """
                <form action='/login' method='POST'>
                  <input id='email' name='email'/>
                  <input id='password' name='password' type='password'/>
                  <button id='submit' type='submit'>Login</button>
                </form>
            """)
            return
        if self.path in ("/dashboard", "/settings") and "test-session=ok" in self.headers.get("Cookie", ""):
            self.respond(200, "<div id='user-menu'>signed in</div>" +
                         "<a href='/dashboard'>Dashboard</a>" +
                         "<a href='/settings'>Settings</a>")
            return
        self.send_response(302)
        self.send_header("Location", "/login")
        self.end_headers()

    def do_POST(self):
        if self.path != "/login":
            self.respond(404, "")
            return
        length = min(int(self.headers.get("Content-Length", "0")), 1024)
        form = parse_qs(self.rfile.read(length).decode("utf-8"))
        if form.get("email") == ["test-user@example.test"] and form.get("password") == ["test-password"]:
            self.send_response(303)
            self.send_header("Set-Cookie", "test-session=ok; HttpOnly; SameSite=Lax")
            self.send_header("Location", "/dashboard")
            self.end_headers()
        else:
            self.respond(403, "<p>Invalid test credentials</p>")


class BrowserSmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.origin = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=5)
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
                "authenticated_selector": "#user-menu",
                "username_env": "ARTEX_TEST_SMOKE_EMAIL",
                "password_env": "ARTEX_TEST_SMOKE_PASSWORD",
            }],
            "seed_paths": ["/dashboard"],
            "protected_paths": ["/dashboard", "/settings"],
            "max_pages_per_role": 8,
            "max_requests": 80,
            "min_delay_ms": 100,
            "navigation_timeout_ms": 10000,
        }

    def test_real_login_and_protected_navigation(self):
        old_email = os.environ.get("ARTEX_TEST_SMOKE_EMAIL")
        old_password = os.environ.get("ARTEX_TEST_SMOKE_PASSWORD")
        os.environ["ARTEX_TEST_SMOKE_EMAIL"] = "test-user@example.test"
        os.environ["ARTEX_TEST_SMOKE_PASSWORD"] = "test-password"
        try:
            report = run(self.plan())
        finally:
            for name, value in [("ARTEX_TEST_SMOKE_EMAIL", old_email),
                                ("ARTEX_TEST_SMOKE_PASSWORD", old_password)]:
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
        self.assertEqual(report["sessions"][0]["state"], "authenticated", report["gaps"])
        self.assertTrue(report["coverage_complete"], report["gaps"])
        self.assertTrue(all(r["role_visits"]["member"]["authenticated"]
                            for r in report["routes"] if r["requires_auth"]))
        self.assertIsNone(report["secure_verdict"])

    def test_incomplete_checkpoint_resumes_inventory_not_prior_auth_credit(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "assessment-input.json"
            old = {k: os.environ.get(k) for k in (
                "ARTEX_TEST_SMOKE_EMAIL", "ARTEX_TEST_SMOKE_PASSWORD")}
            os.environ["ARTEX_TEST_SMOKE_EMAIL"] = "test-user@example.test"
            os.environ["ARTEX_TEST_SMOKE_PASSWORD"] = "test-password"
            try:
                first = run(self.plan(), checkpoint_path=path)
                self.assertTrue(first["coverage_complete"], first["gaps"])
                self.assertEqual(first["run_status"], "finished")
                self.assertTrue(path.is_file())

                # The simulated interruption contains historical successful
                # visits, including a discovered route not in configured seeds.
                prior = json.loads(path.read_text("utf-8"))
                prior["run_status"] = "interrupted"
                prior["coverage_complete"] = False
                prior["routes"].append({
                    "url": self.origin + "/previously-discovered",
                    "requires_auth": True, "visited_authenticated": True,
                    "role_visits": {"member": {"authenticated": True}},
                })
                previous_requests = prior["request_budget"]["used"]
                path.write_text(json.dumps(prior), encoding="utf-8")

                # A failed new login must NOT receive authenticated route
                # credit from the old run. The same intent also keeps its
                # previously consumed request budget.
                os.environ["ARTEX_TEST_SMOKE_PASSWORD"] = "wrong-password"
                resumed = run(self.plan(), checkpoint_path=path)
                self.assertFalse(resumed["coverage_complete"])
                self.assertEqual(resumed["run_status"], "finished")
                self.assertGreater(resumed["request_budget"]["used"], previous_requests)
                past = [r for r in resumed["routes"]
                        if r["url"].endswith("/previously-discovered")]
                self.assertEqual(len(past), 1)
                self.assertEqual(past[0]["role_visits"], {})
                self.assertTrue(any(g["kind"] == "discovered_route_unvisited"
                                    for g in resumed["gaps"]))
            finally:
                for key, value in old.items():
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value

    def test_managed_disconnect_records_incomplete_private_checkpoint(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "assessment-input.json"
            with patch("crawl.connect_managed",
                       side_effect=RuntimeError("PRIVATE_CDP_TOKEN_MUST_NOT_LEAK")):
                with self.assertRaisesRegex(RuntimeError, "browser_run_interrupted"):
                    run(self.plan(), managed=True, checkpoint_path=path)
            data = json.loads(path.read_text("utf-8"))
            self.assertFalse(data["coverage_complete"])
            self.assertEqual(data["run_status"], "interrupted")
            self.assertNotIn("PRIVATE_CDP_TOKEN_MUST_NOT_LEAK",
                             path.read_text("utf-8"))

    def test_bad_credentials_do_not_count_as_coverage(self):
        os.environ["ARTEX_TEST_SMOKE_EMAIL"] = "test-user@example.test"
        os.environ["ARTEX_TEST_SMOKE_PASSWORD"] = "wrong-password"
        try:
            report = run(self.plan())
        finally:
            os.environ.pop("ARTEX_TEST_SMOKE_EMAIL", None)
            os.environ.pop("ARTEX_TEST_SMOKE_PASSWORD", None)
        self.assertFalse(report["coverage_complete"])
        self.assertNotEqual(report["sessions"][0]["state"], "authenticated")


if __name__ == "__main__":
    unittest.main()
