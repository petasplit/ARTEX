import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from model import canonical, new_ledger, validate_plan
from role_navigation import explore_role

ROLE = {"id": "member", "login_url": "/login", "authenticated_selector": "#menu",
        "username_selector": "#u", "password_selector": "#p", "submit_selector": "#go",
        "username_env": "ARTEX_TEST_USER", "password_env": "ARTEX_TEST_PASS"}
PLAN = {"base_url": "https://example.test", "allowed_origins": ["https://example.test"],
        "roles": [ROLE], "protected_paths": ["/a", "/b"], "max_pages_per_role": 10,
        "min_delay_ms": 100, "max_requests": 40}


class TargetClosedError(Exception):
    pass


class Page:
    def __init__(self, ledger, outcomes=None):
        self.ledger = ledger
        self.outcomes = list(outcomes or [])
        self.authenticated = True
        self.url = "https://example.test/"
        self.visits = []

    def goto(self, url, **_):
        self.visits.append(url)
        if not self.ledger.request(url):
            raise RuntimeError("request denied")
        outcome = self.outcomes.pop(0) if self.outcomes else (200, True, url)
        if isinstance(outcome, Exception):
            raise outcome
        status, self.authenticated, self.url = outcome
        return SimpleNamespace(status=status)


class RoleNavigationTests(unittest.TestCase):
    def setUp(self):
        self.config = validate_plan(PLAN)
        self.ledger = new_ledger(self.config)
        self.ledger.mark_session("member", "authenticated")
        self.events = []

    def run_role(self, page, renew, *, pending=None, role=ROLE):
        with patch("role_navigation.time.sleep") as sleep:
            explore_role(page, role, self.ledger, self.config,
                         pending or ["https://example.test/a", "https://example.test/b"],
                         emit=lambda *event: self.events.append(event), renew=renew,
                         canonical_current=lambda value: canonical(value, self.config["base"], self.config["origins"]),
                         visible=lambda page, *_: page.authenticated,
                         collect_links=lambda *_: [], safe_discovered=lambda _: True,
                         discovery_approved=False, cap_links=10, timeout_ms=2000)
        return sleep.call_count

    def test_redirect_expiry_reauthenticates_and_revisits_all_role_routes(self):
        page = Page(self.ledger, [(200, True, "https://example.test/a"),
                                  (200, False, "https://example.test/login")])
        renewed = Page(self.ledger)

        def renew():
            self.assertEqual(self.ledger.sessions["member"]["state"], "expired")
            self.assertTrue(all("member" not in row["role_visits"] for row in self.ledger.routes.values()))
            self.ledger.mark_session("member", "authenticated")
            return renewed

        sleeps = self.run_role(page, renew)
        self.assertEqual(renewed.visits, ["https://example.test/b", "https://example.test/a"])
        self.assertEqual(sleeps, 4)
        self.assertTrue(self.ledger.report()["coverage_complete"])
        self.assertEqual(self.ledger.report()["session_recovery"]["member"]["succeeded"], 1)

    def test_disabled_recovery_leaves_expired_visits_uncredited(self):
        self.config["max_reauth_per_role"] = 0
        page = Page(self.ledger, [(401, False, "https://example.test/a")])
        self.run_role(page, lambda: self.fail("renewal was disabled"))
        self.assertFalse(self.ledger.report()["coverage_complete"])
        self.assertEqual(self.ledger.sessions["member"]["blocker"], "session_reauth_limit_reached")

    def test_repeated_expiry_stops_at_retry_bound(self):
        first = Page(self.ledger, [(401, False, "https://example.test/a")])
        second = Page(self.ledger, [(401, False, "https://example.test/a")])
        count = []

        def renew():
            count.append(1)
            self.ledger.mark_session("member", "authenticated")
            return second

        self.run_role(first, renew)
        self.assertEqual(len(count), 1)
        self.assertEqual(self.ledger.session_recovery["member"]["exhausted"], 1)

    def test_permission_denial_with_marker_does_not_trigger_login(self):
        page = Page(self.ledger, [(403, True, "https://example.test/a")])
        sleeps = self.run_role(page, lambda: self.fail("403 is not session expiry"))
        self.assertEqual(self.ledger.sessions["member"]["state"], "authenticated")
        self.assertEqual(sleeps, 2)
        self.assertFalse(self.ledger.report()["coverage_complete"])
        self.assertEqual(self.ledger.report()["navigation_failures"][0]["reason"], "http_status_rejected")

    def test_error_pages_without_marker_do_not_assert_session_expiry(self):
        for status in (400, 403, 404, 500, 503):
            with self.subTest(status=status):
                self.setUp()
                page = Page(self.ledger, [(status, False, "https://example.test/a")])
                self.run_role(page, lambda: self.fail("error page is not proof of expiry"))
                self.assertEqual(self.ledger.session_recovery["member"]["attempts"], 0)
                self.assertFalse(self.ledger.report()["coverage_complete"])

    def test_page_budget_is_not_reset_by_recovery(self):
        self.config["max_pages_per_role"] = 2
        page = Page(self.ledger, [(200, True, "https://example.test/a"),
                                  (401, False, "https://example.test/b")])
        renewed = Page(self.ledger)

        def renew():
            self.ledger.mark_session("member", "authenticated")
            return renewed

        self.run_role(page, renew)
        self.assertEqual(renewed.visits, [])
        self.assertEqual(self.ledger.sessions["member"]["blocker"], "page_budget_exhausted")

    def test_request_quota_and_connection_loss_never_trigger_extra_requests(self):
        self.ledger.max_requests = 1
        page = Page(self.ledger, [(401, False, "https://example.test/a")])
        self.run_role(page, lambda: self.fail("quota should stop reauthentication"))
        self.assertEqual(self.ledger.requests, 1)
        self.assertEqual(self.ledger.sessions["member"]["blocker"], "request_budget_exhausted")
        self.setUp()
        page = Page(self.ledger, [TargetClosedError("PRIVATE token URL")])
        self.run_role(page, lambda: self.fail("lost browser should not restart login"))
        self.assertEqual(self.ledger.sessions["member"]["blocker"], "browser_connection_interrupted")
        self.assertNotIn("PRIVATE", json.dumps(self.ledger.report()))

    def test_failed_reauth_requires_verified_session_and_preserves_blocker(self):
        page = Page(self.ledger, [(401, False, "https://example.test/a")])

        def renew():
            self.ledger.mark_session("member", "blocked", "otp_requires_operator")
            return None

        self.run_role(page, renew)
        self.assertEqual(self.ledger.sessions["member"]["blocker"], "otp_requires_operator")
        self.assertEqual(self.ledger.session_recovery["member"]["succeeded"], 0)

    def test_invalidation_is_role_isolated_and_passive_api_does_not_regain_test_credit(self):
        self.ledger.expected_roles.append("admin")
        self.ledger.mark_session("admin", "authenticated")
        for role in ("member", "admin"):
            self.ledger.visit(role, "/a", authenticated=True)
        self.ledger.invalidate_session("member", "expired")
        row = self.ledger.routes["https://example.test/a"]
        self.assertNotIn("member", row["role_visits"])
        self.assertTrue(row["role_visits"]["admin"]["authenticated"])
        self.ledger.observe_api("member", "/api", "GET", "fetch")
        self.assertEqual(self.ledger.report()["api_endpoints"], [])

    def test_invalid_recovery_and_boolean_budget_settings_rejected(self):
        for field, values in {"max_reauth_per_role": [-1, 3, True, "1"],
                              "max_requests": [True], "max_pages_per_role": [True]}.items():
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    validate_plan({**PLAN, field: value})


if __name__ == "__main__":
    unittest.main()
