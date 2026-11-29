import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from otp_inbox import OTPInbox, validate_otp_settings
from crawl import _login
from model import new_ledger, validate_plan


class OTPInboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "otp.json"
        self.settings = {"otp_file_env": "ARTEX_TEST_OTP_FILE", "otp_challenge_id": "challenge-1"}
        self.provider = OTPInbox("member", issued_after=1000)

    def secret(self, _, name):
        return str(self.path) if name == "otp_file_env" else ""

    def envelope(self, **changes):
        doc = {"schema": 1, "role": "member", "challenge_id": "challenge-1",
               "issued_at_unix": 1001, "expires_at_unix": 1120, "code": "123456"}
        doc.update(changes)
        self.path.write_text(json.dumps(doc), encoding="utf-8")

    def test_valid_envelope_consumed_once_without_storing_raw_code(self):
        self.envelope()
        self.assertEqual(self.provider.read(self.settings, self.secret, now=1002), "123456")
        self.assertEqual(self.provider.read(self.settings, self.secret, now=1003), "")
        self.assertEqual(self.provider.last_status, "already_consumed")
        self.assertNotIn("123456", repr(self.provider.__dict__))

    def test_consumption_can_span_reauthentication_without_reusing_old_code(self):
        used = set()
        first = OTPInbox("member", issued_after=1000, consumed=used)
        self.envelope()
        self.assertEqual(first.read(self.settings, self.secret, now=1002), "123456")
        renewed = OTPInbox("member", issued_after=1003, consumed=used)
        self.assertEqual(renewed.read(self.settings, self.secret, now=1004), "")
        self.envelope(issued_at_unix=1004, code="654321")
        self.assertEqual(renewed.read(self.settings, self.secret, now=1005), "654321")

    def test_stale_expired_future_wrong_role_and_challenge_fail_closed(self):
        for changes in ({"role": "admin"}, {"challenge_id": "other"},
                        {"issued_at_unix": 900}, {"expires_at_unix": 1001},
                        {"issued_at_unix": 1100}, {"expires_at_unix": 9999},
                        {"issued_at_unix": True}, {"schema": True},
                        {"code": "x" * 25}, {"code": "123 456"}):
            with self.subTest(changes=changes):
                self.envelope(**changes)
                self.assertEqual(self.provider.read(self.settings, self.secret, now=1002), "")

    def test_legacy_requires_fresh_file_and_cannot_satisfy_bound_challenge(self):
        self.path.write_text("123456")
        os.utime(self.path, (1001, 1001))
        legacy = {"otp_file_env": "ARTEX_TEST_OTP_FILE"}
        self.assertEqual(self.provider.read(self.settings, self.secret, now=1002), "")
        self.assertEqual(self.provider.read(legacy, self.secret, now=1002), "123456")
        os.utime(self.path, (900, 900))
        self.assertEqual(OTPInbox("member", issued_after=1000).read(legacy, self.secret, now=1002), "")

    def test_partial_files_and_provider_errors_can_recover(self):
        self.path.write_text('{"schema":1')
        self.assertEqual(self.provider.read(self.settings, self.secret, now=1002), "")
        self.envelope()
        self.assertEqual(self.provider.read(self.settings, self.secret, now=1002), "123456")

    def test_oversized_and_symlink_files_rejected(self):
        self.path.write_text("x" * 4097)
        self.assertEqual(self.provider.read(self.settings, self.secret, now=1002), "")
        self.path.unlink()
        target = self.path.parent / "secret"
        target.write_text("123456")
        try:
            self.path.symlink_to(target)
        except OSError:
            self.skipTest("symlinks unavailable")
        self.assertEqual(self.provider.read(self.settings, self.secret, now=1002), "")

    def test_inline_code_is_explicit_unbound_and_not_truncated(self):
        settings = {"otp_env": "ARTEX_TEST_OTP"}
        self.assertEqual(self.provider.read(settings, lambda *_: " 123456 ", now=1002), "123456")
        self.assertEqual(self.provider.read(settings, lambda *_: "x" * 25, now=1002), "")

    def test_wait_polls_until_fresh_delivery_with_monotonic_deadline(self):
        with patch.object(self.provider, "read", side_effect=["", "123456"]), \
             patch("otp_inbox.time.monotonic", side_effect=[1, 1.1]), \
             patch("otp_inbox.time.sleep") as sleep:
            self.assertEqual(self.provider.wait(self.settings, 1000, self.secret), "123456")
            sleep.assert_called_once_with(0.25)

    def test_invalid_plan_settings_rejected_early(self):
        for settings in ({"otp_challenge_id": "x"},
                         {"otp_challenge_id": "../x", "otp_file_env": "ARTEX_TEST_OTP_FILE"},
                         {"otp_challenge_id": 3, "otp_file_env": "ARTEX_TEST_OTP_FILE"}):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                validate_otp_settings(settings)

    def test_runner_fills_declared_otp_field_and_verifies_authentication(self):
        test = self
        events = []

        class Locator:
            def __init__(self, page, selector):
                self.page, self.selector, self.first = page, selector, self

            def wait_for(self, **_):
                if ((self.selector == "#otp" and self.page.stage == "otp") or
                        (self.selector == "#profile" and self.page.stage == "authenticated")):
                    return
                raise RuntimeError("not visible")

            def fill(self, value, **_):
                events.append(("fill", self.selector, value))

            def click(self, **_):
                events.append(("click", self.selector))
                if self.selector == "#submit":
                    stamp = int(time.time())
                    test.envelope(issued_at_unix=stamp, expires_at_unix=stamp + 120)
                    self.page.stage = "otp"
                elif self.selector == "#verify" and ("fill", "#otp", "123456") in events:
                    self.page.stage = "authenticated"

        class Page:
            stage = "login"

            def goto(self, *_, **__):
                pass

            def locator(self, selector):
                return Locator(self, selector)

        role = {"id": "member", "login_url": "/login", "username_selector": "#user",
                "password_selector": "#pass", "submit_selector": "#submit",
                "authenticated_selector": "#profile", "username_env": "ARTEX_TEST_USER",
                "password_env": "ARTEX_TEST_PASS", "otp_file_env": "ARTEX_TEST_OTP_FILE",
                "otp_challenge_id": "challenge-1", "otp_selector": "#otp", "otp_submit_selector": "#verify"}
        config = validate_plan({"base_url": "https://example.test", "allowed_origins": ["https://example.test"],
                                "roles": [role], "protected_paths": ["/profile"]})
        ledger = new_ledger(config)
        with patch.dict(os.environ, {"ARTEX_TEST_USER": "member@example.test", "ARTEX_TEST_PASS": "test-pass",
                                     "ARTEX_TEST_OTP_FILE": str(self.path)}):
            self.assertTrue(_login(Page(), role, ledger, config["base"], 2000))
        self.assertIn(("fill", "#otp", "123456"), events)
        self.assertEqual(events[-1], ("click", "#verify"))
        self.assertEqual(ledger.sessions["member"]["state"], "authenticated")
        self.assertNotIn("123456", json.dumps(ledger.report()))


if __name__ == "__main__":
    unittest.main()
