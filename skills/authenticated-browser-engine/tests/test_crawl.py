import os
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch, Mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from crawl import _otp_code, _secret, _wait_for_otp, save_private_json, _safe_route, _login, _role_routes, _fresh_context
from model import new_ledger, validate_plan

PLAN = {
 "base_url":"https://lab.example.test",
 "allowed_origins":["https://lab.example.test"],
 "roles":[{"id":"test", "login_url":"/login",
           "username_selector":"#u","password_selector":"#p",
           "submit_selector":"#submit","authenticated_selector":"#menu",
           "username_env":"ARTEX_TEST_BROWSER_USER",
           "password_env":"ARTEX_TEST_BROWSER_PASS"}],
 "protected_paths":["/profile"]
}


class BrowserRunnerTests(unittest.TestCase):
    def test_later_roles_receive_approved_shared_route_inventory_without_visit_credit(self):
        config = validate_plan(PLAN)
        ledger = new_ledger(config)
        ledger.discover("/member-only-link", protected=True)
        ledger.discover("/logout", protected=True)
        approved = {**PLAN, "crawl_discovered_links": True, "operator_approved_link_navigation": True}
        self.assertIn("https://lab.example.test/member-only-link", _role_routes(ledger, config, approved))
        self.assertNotIn("https://lab.example.test/logout", _role_routes(ledger, config, approved))
        self.assertNotIn("https://lab.example.test/member-only-link", _role_routes(ledger, config, PLAN))
        self.assertEqual(ledger.routes["https://lab.example.test/member-only-link"]["role_visits"], {})

    def test_session_renewal_never_repeats_signup(self):
        role = {**PLAN["roles"][0], "signup": {"enabled": True, "operator_approved": True,
                "url": "/signup", "username_selector": "#signup-user",
                "password_selector": "#signup-pass", "submit_selector": "#signup"}}
        page = Mock()
        ledger = new_ledger(validate_plan(PLAN))
        with patch.dict(os.environ, {"ARTEX_TEST_BROWSER_USER": "member@example.test",
                                     "ARTEX_TEST_BROWSER_PASS": "test-password"}), \
             patch("crawl._visible", side_effect=lambda page, selector, timeout: bool(selector)):
            self.assertTrue(_login(page, role, ledger, "https://lab.example.test", 2000, allow_signup=False))
        page.goto.assert_called_once_with("https://lab.example.test/login", wait_until="domcontentloaded", timeout=2000)

    def test_invalid_navigation_limits_rejected_during_preflight(self):
        for key, value in (("navigation_timeout_ms", True),
                           ("navigation_timeout_ms", "2000"),
                           ("max_links_per_page", False),
                           ("max_links_per_page", "20"),
                           ("min_delay_ms", True)):
            with self.subTest(key=key, value=value):
                with self.assertRaises(ValueError):
                    validate_plan({**PLAN, key: value})

    def test_failed_context_setup_closes_browser_context(self):
        ledger = new_ledger(validate_plan(PLAN))
        browser = Mock()
        context = browser.new_context.return_value
        context.route_web_socket.side_effect = RuntimeError("socket setup failed")
        with self.assertRaisesRegex(RuntimeError, "socket setup failed"):
            _fresh_context(browser, ledger, 2000, role="test")
        context.close.assert_called_once()
        context.new_page.assert_not_called()

    def test_waits_for_configured_otp_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "code.txt"
            role = {"otp_file_env": "ARTEX_TEST_OTP_FILE"}
            with patch.dict(os.environ, {"ARTEX_TEST_OTP_FILE": str(path)}):
                writer = threading.Timer(0.1, lambda: path.write_text("123456"))
                writer.start()
                try:
                    self.assertEqual(_wait_for_otp(role, 2500), "123456")
                finally:
                    writer.join()

    def test_no_secret_in_invalid_env(self):
        self.assertEqual(_secret({"username_env":"AWS_SECRET_ACCESS_KEY"},"username_env"),"")

    def test_reject_unscoped_route(self):
        ledger=new_ledger(validate_plan(PLAN))
        with self.assertRaises(ValueError):
            _safe_route(ledger,ledger.base,"https://elsewhere.test/dashboard")

    def test_otp_file_reads_only_private_small_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/"otp"
            f.write_text("123456",encoding="utf-8")
            role={"otp_file_env":"ARTEX_TEST_OTP_FILE"}
            old=os.environ.get("ARTEX_TEST_OTP_FILE")
            os.environ["ARTEX_TEST_OTP_FILE"]=str(f)
            try:
                self.assertEqual(_otp_code(role),"123456")
            finally:
                if old is None: os.environ.pop("ARTEX_TEST_OTP_FILE",None)
                else: os.environ["ARTEX_TEST_OTP_FILE"]=old

    def test_checkpoint_does_not_follow_symlink_or_predictable_temp(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            private = root / "private.json"
            private.write_text("PRIVATE_UNCHANGED", encoding="utf-8")
            link = root / "checkpoint.json"
            try:
                link.symlink_to(private)
            except OSError:
                self.skipTest("symlink unavailable")
            with self.assertRaises(ValueError):
                save_private_json(link, {"schema": 1})
            self.assertEqual(private.read_text("utf-8"), "PRIVATE_UNCHANGED")
            link.unlink()
            (root / "checkpoint.json.tmp").write_text("stale", encoding="utf-8")
            save_private_json(link, {"schema": 1})
            self.assertTrue(link.is_file())
            self.assertEqual((root / "checkpoint.json.tmp").read_text("utf-8"),
                             "stale")

    def test_private_metadata_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"assessment-input.json"
            save_private_json(p,{"schema":1,"secure_verdict":None})
            self.assertTrue(p.is_file())
            self.assertIn('"secure_verdict": null',p.read_text("utf-8"))
            self.assertFalse((Path(tmp)/"assessment-input.json.tmp").exists())

if __name__ == "__main__":
    unittest.main()
