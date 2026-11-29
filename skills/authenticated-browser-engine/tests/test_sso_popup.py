import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from model import new_ledger, validate_plan

APP="http://127.0.0.1:9876"
IDP="http://127.0.0.1:9877"

def plan():
    return {
        "base_url": APP, "allowed_origins": [APP],
        "roles": [{
            "id": "member", "login_url": "/login",
            "authenticated_selector": "#user-menu",
            "sso": {
                "operator_approved": True,
                "allowed_idp_origins": [IDP],
                "trigger_selector": "#login-sso",
                "username_selector": "#sso-email",
                "password_selector": "#sso-password",
                "submit_selector": "#sso-submit",
                "username_env": "ARTEX_TEST_SSO_EMAIL",
                "password_env": "ARTEX_TEST_SSO_PASSWORD",
            }
        }],
        "protected_paths": ["/settings"]
    }


class SSOPlanTests(unittest.TestCase):
    def test_explicit_idp_is_validated_and_request_metered(self):
        ledger=new_ledger(validate_plan(plan()))
        self.assertTrue(ledger.request(IDP + "/auth"))
        self.assertFalse(ledger.request("http://127.0.0.1:9878/auth"))
        self.assertEqual(ledger.requests, 1)

    def test_unapproved_popup_blocked(self):
        p=plan()
        p["roles"][0]["sso"]["operator_approved"]=False
        with self.assertRaises(ValueError):
            validate_plan(p)

    def test_no_wildcard_idp(self):
        p=plan()
        p["roles"][0]["sso"]["allowed_idp_origins"]=["https://*.example.test"]
        with self.assertRaises(ValueError):
            validate_plan(p)

    def test_no_ambient_idp_credentials(self):
        p=plan()
        p["roles"][0]["sso"]["password_env"]="PERSONAL_PASSWORD"
        with self.assertRaises(ValueError):
            validate_plan(p)

    def test_wrong_port_denied(self):
        ledger=new_ledger(validate_plan(plan()))
        self.assertFalse(ledger.request("http://127.0.0.1:9879/"))

if __name__ == "__main__":
    unittest.main()
