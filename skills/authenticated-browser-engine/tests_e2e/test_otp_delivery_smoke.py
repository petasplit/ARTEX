"""Real local-browser OTP regression; no external providers or accounts."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from crawl import _fresh_context, _login
from model import new_ledger, validate_plan


class OTPFixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def html(self, text):
        body = text.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, path):
        self.send_response(303)
        self.send_header("Location", path)
        self.end_headers()

    def do_GET(self):
        if self.path == "/login":
            self.html('<form action="/login" method="post"><input id="user" name="user">'
                      '<input id="pass" name="pass"><button id="submit">Sign in</button></form>')
        elif self.path == "/otp":
            self.html('<form action="/otp" method="post"><input id="code" name="code">'
                      '<button id="verify">Verify</button></form>')
        elif self.path == "/account" and self.server.verified:
            self.html('<div id="authenticated">Test account</div>')
        else:
            self.redirect("/login")

    def do_POST(self):
        form = parse_qs(self.rfile.read(min(int(self.headers.get("Content-Length", "0")), 1024)).decode())
        if self.path == "/login" and form.get("user") == ["member@example.test"] and form.get("pass") == ["test-password"]:
            stamp = int(time.time())
            envelope = {"schema": 1, "role": "member", "challenge_id": "fixture-1",
                        "issued_at_unix": stamp, "expires_at_unix": stamp + 120, "code": "827361"}
            if self.server.scenario == "expired":
                envelope["issued_at_unix"], envelope["expires_at_unix"] = stamp - 120, stamp - 1
            elif self.server.scenario == "wrong-challenge":
                envelope["challenge_id"] = "different-challenge"
            self.server.code_path.write_text(json.dumps(envelope))
            self.redirect("/otp")
        elif self.path == "/otp":
            self.server.otp_submissions += 1
            self.server.verified = form.get("code") == ["827361"]
            self.redirect("/account" if self.server.verified else "/otp")
        else:
            self.redirect("/login")


class OTPDeliverySmoke(unittest.TestCase):
    def test_json_delivery_enters_correct_field_and_rejects_stale_challenge(self):
        from playwright.sync_api import sync_playwright
        with tempfile.TemporaryDirectory() as tmp:
            server = ThreadingHTTPServer(("127.0.0.1", 0), OTPFixture)
            server.code_path = Path(tmp) / "code.json"
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            origin = f"http://127.0.0.1:{server.server_port}"
            role = {"id": "member", "login_url": "/login", "username_selector": "#user",
                    "password_selector": "#pass", "submit_selector": "#submit",
                    "authenticated_selector": "#authenticated", "username_env": "ARTEX_TEST_OTP_USER",
                    "password_env": "ARTEX_TEST_OTP_PASS", "otp_selector": "#code",
                    "otp_submit_selector": "#verify", "otp_file_env": "ARTEX_TEST_OTP_FILE",
                    "otp_challenge_id": "fixture-1"}
            config = validate_plan({"base_url": origin, "allowed_origins": [origin],
                                    "roles": [role], "protected_paths": ["/account"]})
            try:
                with patch.dict(os.environ, {"ARTEX_TEST_OTP_USER": "member@example.test",
                                             "ARTEX_TEST_OTP_PASS": "test-password",
                                             "ARTEX_TEST_OTP_FILE": str(server.code_path)}), sync_playwright() as p:
                    if not Path(p.chromium.executable_path).is_file():
                        self.skipTest("Matching Playwright Chromium is not installed")
                    browser = p.chromium.launch(headless=True)
                    try:
                        for scenario in ("valid", "expired", "wrong-challenge"):
                            with self.subTest(scenario=scenario):
                                server.scenario, server.verified, server.otp_submissions = scenario, False, 0
                                server.code_path.unlink(missing_ok=True)
                                ledger = new_ledger(config)
                                context, page = _fresh_context(browser, ledger, 2500)
                                try:
                                    result = _login(page, role, ledger, origin, 2500)
                                    self.assertEqual(result, scenario == "valid")
                                    self.assertEqual(server.otp_submissions, 1 if result else 0)
                                    self.assertNotIn("827361", json.dumps(ledger.report()))
                                    self.assertEqual(ledger.sessions["member"]["state"], "authenticated" if result else "blocked")
                                finally:
                                    context.close()
                    finally:
                        browser.close()
            finally:
                server.shutdown()
                worker.join(timeout=5)
                server.server_close()


if __name__ == "__main__":
    unittest.main()
