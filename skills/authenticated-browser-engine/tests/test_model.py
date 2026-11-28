import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from model import canonical, validate_plan, new_ledger

BASE = {
  "base_url": "https://app.example.test/",
  "allowed_origins": ["https://app.example.test"],
  "roles": [{
    "id":"member", "login_url":"/login",
    "username_selector":"#email", "password_selector":"#password",
    "submit_selector":"#submit", "authenticated_selector":"#user-menu",
    "username_env":"ARTEX_TEST_MEMBER_EMAIL", "password_env":"ARTEX_TEST_MEMBER_PASSWORD"
  }],
  "seed_paths":["/dashboard"], "protected_paths":["/settings"]
}


class BrowserPolicyTests(unittest.TestCase):
    def test_query_secret_not_in_urls(self):
        self.assertEqual(canonical("https://app.example.test/settings?t=supersecret",
                                   BASE["base_url"], {"https://app.example.test"}),
                         "https://app.example.test/settings")

    def test_exact_host_not_suffix(self):
        allowed={"https://app.example.test"}
        self.assertIsNone(canonical("https://app.example.test.evil.test/", BASE["base_url"], allowed))
        self.assertIsNone(canonical("https://other.example.test/", BASE["base_url"], allowed))

    def test_username_in_url_denied(self):
        self.assertIsNone(canonical("https://user:password@app.example.test/",
                                   BASE["base_url"], {"https://app.example.test"}))

    def test_empty_scope_denied(self):
        with self.assertRaises(ValueError):
            validate_plan({**BASE, "allowed_origins": []})

    def test_route_status_not_implicitly_complete(self):
        plan=validate_plan(BASE)
        ledger=new_ledger(plan)
        ledger.mark_session("member","authenticated")
        ledger.visit("member","/dashboard", authenticated=True)
        report=ledger.report()
        self.assertFalse(report["coverage_complete"])
        self.assertTrue(any(g["kind"]=="discovered_route_unvisited" for g in report["gaps"]))
        ledger.visit("member","/settings", authenticated=True)
        self.assertTrue(ledger.report()["coverage_complete"])
        self.assertIsNone(ledger.report()["secure_verdict"])

    def test_multi_role_coverage(self):
        extended={**BASE, "roles": BASE["roles"] + [{
            **BASE["roles"][0], "id":"admin",
            "username_env":"ARTEX_TEST_ADMIN_EMAIL",
            "password_env":"ARTEX_TEST_ADMIN_PASSWORD"}]}
        ledger=new_ledger(validate_plan(extended))
        ledger.mark_session("member","authenticated")
        ledger.visit("member","/settings",authenticated=True)
        ledger.visit("member","/dashboard",authenticated=True)
        self.assertFalse(ledger.report()["coverage_complete"])
        ledger.mark_session("admin","authenticated")
        ledger.visit("admin","/settings",authenticated=True)
        ledger.visit("admin","/dashboard",authenticated=True)
        self.assertTrue(ledger.report()["coverage_complete"])

    def test_discovered_routes_are_not_automatically_covered(self):
        ledger=new_ledger(validate_plan(BASE))
        ledger.mark_session("member","authenticated")
        ledger.visit("member","/settings",authenticated=True)
        ledger.visit("member","/dashboard",authenticated=True)
        ledger.discover("/account/billing", protected=True)
        report=ledger.report()
        self.assertFalse(report["coverage_complete"])
        self.assertTrue(any(g["kind"]=="discovered_route_unvisited"
                            for g in report["gaps"]))

    def test_no_protected_routes_no_complete_claim(self):
        plan={**BASE, "protected_paths": []}
        ledger=new_ledger(validate_plan(plan))
        ledger.mark_session("member","authenticated")
        ledger.visit("member","/dashboard",authenticated=True)
        self.assertFalse(ledger.report()["coverage_complete"])

    def test_request_budget_deny(self):
        ledger=new_ledger(validate_plan({**BASE,"max_requests":1}))
        self.assertTrue(ledger.request("https://app.example.test/home"))
        self.assertFalse(ledger.request("https://app.example.test/home"))
        self.assertFalse(ledger.request("https://other.example.test/"))
        self.assertEqual(ledger.requests,1)
        self.assertEqual(ledger.denied_requests,2)

    def test_password_env_name_restricted(self):
        bad={**BASE,"roles":[{**BASE["roles"][0],"password_env":"PRODUCTION_PASSWORD"}]}
        with self.assertRaises(ValueError):
            validate_plan(bad)

    def test_redirect_url_outside_rejected(self):
        ledger=new_ledger(validate_plan(BASE))
        self.assertFalse(ledger.request("https://evil.test/"))

    def test_no_secret_values_in_report(self):
        plan=validate_plan(BASE)
        ledger=new_ledger(plan)
        ledger.mark_session("member","blocked","mfa_required")
        report=ledger.report()
        self.assertNotIn("password", str(report))
        self.assertTrue(report["gaps"])


if __name__ == "__main__":
    unittest.main()
