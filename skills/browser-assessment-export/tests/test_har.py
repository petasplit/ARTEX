import importlib.util
import sys
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "scripts" / "from_har.py"
spec = importlib.util.spec_from_file_location("from_har", MODULE)
r = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = r
spec.loader.exec_module(r)


class HARTests(unittest.TestCase):
    def setUp(self):
        self.har = {"log": {"entries": [
            {"request": {"url": "https://app.example.test/private?auth=secret",
                         "method": "GET", "headers": [{"name": "Cookie", "value": "secret"}]},
             "response": {"status": 200, "content": {"text": "private-data"}}},
            {"request": {"url": "https://elsewhere.example/account", "method": "GET"},
             "response": {"status": 200}},
        ]}}

    def test_strips_private_values(self):
        report = r.export(self.har, ["app.example.test"])
        text = str(report)
        self.assertNotIn("secret", text)
        self.assertNotIn("private-data", text)
        self.assertEqual(len(report["routes"]), 1)
        self.assertFalse(report["routes"][0]["visited"])

    def test_visits_require_explicit_evidence(self):
        report = r.export(self.har, ["app.example.test"],
            route_visits=[{"url": "https://app.example.test/private",
                           "navigation_observed": True,
                           "authenticated_test_role": True}],
            sessions=[{"role": "member", "authenticated_checked": True}])
        self.assertTrue(report["routes"][0]["visited_authenticated"])
        self.assertEqual(report["sessions"][0]["state"], "authenticated")

    def test_no_implicit_login(self):
        report = r.export(self.har, ["app.example.test"],
            sessions=[{"role": "member", "authenticated_checked": False}])
        self.assertEqual(report["sessions"][0]["state"], "unknown")

    def test_exact_host_only(self):
        report = r.export(self.har, ["example.test"])
        self.assertEqual(report["routes"], [])

    def test_scope_required(self):
        with self.assertRaises(ValueError):
            r.export(self.har, [])

if __name__ == "__main__":
    unittest.main()
