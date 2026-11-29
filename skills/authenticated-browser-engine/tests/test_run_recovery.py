"""Runner integration through injected browser transport; no real browser."""
import json
from pathlib import Path
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from crawl import run
from session_vault import SessionVaultError

ROLE = {"id": "member", "login_url": "/login", "authenticated_selector": "#menu",
        "username_selector": "#u", "password_selector": "#p", "submit_selector": "#go",
        "username_env": "ARTEX_TEST_USER", "password_env": "ARTEX_TEST_PASS",
        "signup": {"enabled": True, "operator_approved": True, "url": "/signup"}}


class Page:
    def __init__(self, ledger, expire=False):
        self.ledger, self.expire = ledger, expire
        self.url, self.authenticated = "", True
        self.count = 0

    def goto(self, url, **_):
        if not self.ledger.request(url):
            raise RuntimeError("quota denied")
        self.count += 1
        self.authenticated = not (self.expire and self.count == 2)
        self.url = url if self.authenticated else "https://example.test/login"
        return SimpleNamespace(status=200)


class RunRecoveryTests(unittest.TestCase):
    def exercise(self, tmp, *, renewal_ok=True, vault_failure=False, progress_failure=False):
        browser = Mock()
        transport = Mock()
        transport.__enter__ = Mock(return_value=SimpleNamespace(chromium=SimpleNamespace(launch=Mock(return_value=browser))))
        transport.__exit__ = Mock(return_value=False)
        module = ModuleType("playwright.sync_api")
        module.sync_playwright = lambda: transport
        contexts, logins = [], []

        def fresh(browser, ledger, timeout, *_, **__):
            context = Mock()
            context.storage_state.return_value = {"cookies": [], "origins": []}
            page = Page(ledger, expire=not contexts)
            contexts.append((context, page))
            return context, page

        def login(page, role, ledger, base, timeout, **options):
            logins.append(options)
            if len(logins) == 2 and not renewal_ok:
                ledger.mark_session("member", "blocked", "otp_requires_operator")
                return False
            ledger.mark_session("member", "authenticated")
            return True

        plan = {"base_url": "https://example.test", "allowed_origins": ["https://example.test"],
                "roles": [ROLE], "protected_paths": ["/a", "/b"], "max_pages_per_role": 10,
                "max_requests": 30, "min_delay_ms": 100,
                "session_vault": {"enabled": True, "operator_approved": True, "directory": str(Path(tmp) / "vault")}}
        stores = [None, SessionVaultError("PRIVATE_STORE_DETAIL")] if vault_failure else [None, None]
        checkpoint = Path(tmp) / "assessment-input.json"
        with patch.dict(sys.modules, {"playwright": ModuleType("playwright"), "playwright.sync_api": module}), \
             patch("crawl._fresh_context", side_effect=fresh), \
             patch("crawl._login", side_effect=login), \
             patch("crawl._visible", side_effect=lambda page, *_: page.authenticated), \
             patch("crawl._collect_links", return_value=[]), \
             patch("crawl.restore", return_value=None), \
             patch("crawl.store", side_effect=stores) as store, \
             patch("crawl.discard") as discard, \
             patch("crawl.SharedQuota.from_env", return_value=None), \
             patch("role_navigation.time.sleep"):
            if progress_failure:
                def record(role, stage, **fields):
                    if stage == "role_completed":
                        raise ValueError("progress file unavailable")
                with self.assertRaisesRegex(RuntimeError, "browser_run_interrupted"):
                    run(plan, progress=SimpleNamespace(record=record), checkpoint_path=checkpoint)
                report = json.loads(checkpoint.read_text())
            else:
                report = run(plan, checkpoint_path=checkpoint)
        self.assertEqual(len(contexts), 2)
        for context, _ in contexts:
            context.close.assert_called_once()
        browser.close.assert_called_once()
        self.assertEqual(len(logins), 2)
        self.assertFalse(logins[1]["allow_signup"])
        self.assertIs(logins[0]["consumed_otp"], logins[1]["consumed_otp"])
        discard.assert_called_once()
        self.assertEqual(store.call_count, 2 if renewal_ok else 1)
        persisted = json.loads(checkpoint.read_text())
        self.assertEqual(persisted["coverage_complete"], report["coverage_complete"])
        self.assertNotIn("PRIVATE_STORE_DETAIL", json.dumps(persisted))
        return report

    def test_runner_replaces_context_refreshes_vault_and_rechecks_visits(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = self.exercise(tmp)
        self.assertTrue(report["coverage_complete"])
        self.assertEqual(report["session_recovery"]["member"]["succeeded"], 1)
        self.assertEqual(report["request_budget"]["used"], 4)

    def test_failed_otp_recovery_remains_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = self.exercise(tmp, renewal_ok=False)
        self.assertFalse(report["coverage_complete"])
        self.assertEqual(report["sessions"][0]["blocker"], "otp_requires_operator")

    def test_progress_failure_still_closes_context_and_persists_interruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = self.exercise(tmp, progress_failure=True)
        self.assertFalse(report["coverage_complete"])
        self.assertEqual(report["run_status"], "interrupted")

    def test_vault_refresh_failure_does_not_continue_with_unstored_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = self.exercise(tmp, vault_failure=True)
        self.assertFalse(report["coverage_complete"])
        self.assertEqual(report["sessions"][0]["blocker"], "session_vault_write_failed")


if __name__ == "__main__":
    unittest.main()
