import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from model import new_ledger, validate_plan

PLAN = {
    "base_url": "https://lab.example.test",
    "allowed_origins": ["https://lab.example.test"],
    "roles": [
        {"id": "member", "login_url": "/login", "authenticated_selector": "#user",
         "username_selector": "#email", "password_selector": "#pass",
         "submit_selector": "#go", "username_env": "ARTEX_TEST_MEMBER",
         "password_env": "ARTEX_TEST_MEMBER_PASSWORD"},
        {"id": "admin", "login_url": "/login", "authenticated_selector": "#admin",
         "username_selector": "#email", "password_selector": "#pass",
         "submit_selector": "#go", "username_env": "ARTEX_TEST_ADMIN",
         "password_env": "ARTEX_TEST_ADMIN_PASSWORD"},
    ],
    "protected_paths": ["/dashboard"],
}


class PassiveAuthenticatedAPIInventoryTests(unittest.TestCase):
    def setUp(self):
        self.ledger = new_ledger(validate_plan(PLAN))

    def test_unverified_session_never_records_api(self):
        self.ledger.observe_api("member", "https://lab.example.test/api/orders",
                                "GET", "fetch")
        self.ledger.mark_session("member", "blocked")
        self.ledger.observe_api("member", "/api/orders", "GET", "xhr")
        self.assertEqual(self.ledger.report()["api_endpoints"], [])

    def test_passive_inventory_is_bounded_private_and_role_aware(self):
        self.ledger.mark_session("member", "authenticated")
        self.ledger.mark_session("admin", "authenticated")
        self.ledger.observe_api("member", "https://lab.example.test/api/orders?token=SECRET",
                                "GET", "fetch")
        self.ledger.observe_api("member", "https://lab.example.test/api/orders?token=OTHER",
                                "GET", "xhr")
        self.ledger.observe_api("admin", "https://lab.example.test/api/orders",
                                "GET", "fetch")
        api = self.ledger.report()["api_endpoints"]
        self.assertEqual(len(api), 1)
        self.assertEqual(api[0]["url"], "https://lab.example.test/api/orders")
        self.assertEqual(api[0]["method"], "GET")
        self.assertEqual(api[0]["observations"], 3)
        self.assertEqual(api[0]["roles_observed"], ["admin", "member"])
        self.assertTrue(api[0]["passive_only"])
        self.assertNotIn("SECRET", str(api))
        self.assertNotIn("OTHER", str(api))
        self.assertFalse(self.ledger.report()["coverage_complete"])

    def test_off_origin_idp_and_nonxhr_requests_never_added(self):
        self.ledger.mark_session("member", "authenticated")
        for url, method, kind in [
            ("https://lab.example.test.evil.test/api/users", "GET", "fetch"),
            ("https://idp.example.test/api/session", "GET", "fetch"),
            ("https://lab.example.test/api/users", "GET", "document"),
            ("https://lab.example.test/api/users", "TRACE", "fetch"),
            ("https://user:pass@lab.example.test/api/users", "GET", "xhr"),
        ]:
            self.ledger.observe_api("member", url, method, kind)
        self.assertEqual(self.ledger.report()["api_endpoints"], [])

    def test_inventory_cap_and_no_active_request_consumption(self):
        self.ledger.mark_session("member", "authenticated")
        for n in range(180):
            self.ledger.observe_api("member", f"https://lab.example.test/api/item/{n}",
                                    "GET", "fetch")
        report = self.ledger.report()
        self.assertEqual(len(report["api_endpoints"]), 160)
        self.assertEqual(self.ledger.requests, 0)
        self.assertEqual(report["request_budget"]["used"], 0)


if __name__ == "__main__":
    unittest.main()
