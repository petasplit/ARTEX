import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from auth_flow import login_steps, validate_login_flow
from model import validate_plan


ROLE = {
    "id": "member", "login_url": "/signin",
    "username_selector": "#email", "password_selector": "#password",
    "submit_selector": "#login", "authenticated_selector": "#profile",
    "username_env": "ARTEX_TEST_ACCOUNT_USER",
    "password_env": "ARTEX_TEST_ACCOUNT_PASS",
    "operator_approved_login_flow": True,
    "login_flow": [
        {"action": "fill_username", "selector": "#step1"},
        {"action": "click", "selector": "#next"},
        {"action": "wait_visible", "selector": "#step2"},
        {"action": "fill_password", "selector": "#step2"},
        {"action": "click", "selector": "#signin"},
    ],
}
PLAN = {"base_url": "https://lab.example.test",
        "allowed_origins": ["https://lab.example.test"],
        "roles": [ROLE], "protected_paths": ["/account"]}


class Locator:
    def __init__(self, events, selector):
        self.events, self.selector = events, selector
        self.first = self
    def click(self, timeout=None):
        self.events.append(("click", self.selector))
    def fill(self, value, timeout=None):
        self.events.append(("fill", self.selector, value))


class Page:
    def __init__(self):
        self.events = []
    def locator(self, selector):
        return Locator(self.events, selector)


class AuthFlowTests(unittest.TestCase):
    def test_multi_page_login_flow(self):
        self.assertEqual(validate_plan(PLAN)["roles"][0]["id"], "member")
        page = Page()
        result = login_steps(
            page, ROLE, ROLE["login_flow"],
            lambda r, k: {"username_env": "test@example.test",
                          "password_env": "PRIVATE_PASSWORD"}.get(k, ""),
            lambda r: "", lambda p, sel, t: True, 2000)
        self.assertEqual(result, "")
        self.assertEqual([e[0] for e in page.events],
                         ["fill", "click", "fill", "click"])
        self.assertEqual(page.events[0][2], "test@example.test")
        self.assertEqual(page.events[2][2], "PRIVATE_PASSWORD")

    def test_approval_and_safe_steps_are_mandatory(self):
        for change in (
            {**ROLE, "operator_approved_login_flow": False},
            {**ROLE, "login_flow": [{"action": "eval", "selector": "alert(1)"}]},
            {**ROLE, "login_flow": ROLE["login_flow"] * 3},
            {**ROLE, "login_flow": [{"action": "click", "selector": "#next"}]},
        ):
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    validate_plan({**PLAN, "roles": [change]})

    def test_missing_otp_requires_operator(self):
        flow = [
            {"action": "fill_username", "selector": "#email"},
            {"action": "fill_password", "selector": "#pass"},
            {"action": "fill_otp", "selector": "#otp"},
            {"action": "click", "selector": "#submit"},
        ]
        page = Page()
        blocker = login_steps(page, ROLE, flow, lambda r, k: "TEST",
                              lambda r: "", lambda p, s, t: True, 2000)
        self.assertEqual(blocker, "otp_requires_operator")
        self.assertNotIn(("click", "#submit"), page.events)


if __name__ == "__main__":
    unittest.main()
