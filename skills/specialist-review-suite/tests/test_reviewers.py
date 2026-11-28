import importlib.util
import sys
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "scripts" / "reviewers.py"
spec = importlib.util.spec_from_file_location("reviewers", MODULE)
r = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = r
spec.loader.exec_module(r)


class ReviewerTests(unittest.TestCase):
    def test_all_roles_runnable(self):
        result = r.review({})
        self.assertEqual(len(result["roles_executed"]), 12)
        self.assertEqual(result["secure_verdict"], None)
        self.assertEqual(result["status"], "review_needed")

    def test_explicit_out_of_scope(self):
        r1 = r.check_scope({"allowed_hosts": ["lab.example.test"], "routes": [
            {"url": "https://lab.example.test/"}, {"url": "https://elsewhere.test/"}
        ]})
        self.assertTrue(r1["blockers"])

    def test_auth_unvisited_not_complete(self):
        report = r.review({
            "sessions": [{"role": "member", "state": "blocked", "blocker": "mfa"}],
            "routes": [{"url": "https://lab.example.test/settings",
                        "requires_auth": True, "visited": False, "discovered": True}],
        }, ["authentication-auditor", "route-coverage-analyst"])
        self.assertEqual(report["status"], "review_needed")
        self.assertTrue(report["blockers"])
        self.assertTrue(report["gaps"])

    def test_role_specific_route_matrix(self):
        base = {
            "roles_expected": ["member", "admin"],
            "routes": [{"url": "https://lab.example.test/settings",
                        "discovered": True, "visited": True,
                        "visited_authenticated": True, "requires_auth": True,
                        "role_visits": {"member": {"authenticated": True}}}],
        }
        report = r.check_routes(base)
        self.assertEqual(report["metrics"]["protected_unverified"], 1)
        self.assertTrue(any("admin" in g for g in report["gaps"]))
        base["routes"][0]["role_visits"]["admin"] = {"authenticated": True}
        self.assertEqual(r.check_routes(base)["status"], "reviewed")

    def test_report_missing_sections(self):
        report = r.review({"report_sections": ["scope"]}, ["report-integrity-reviewer"])
        self.assertIn("report_section_missing:impact", report["gaps"])

    def test_controls_need_repeats(self):
        report = r.check_controls({"baseline": [{"status": 200}]})
        self.assertEqual(report["status"], "gap")

    def test_proof_metadata_is_not_verified_vuln(self):
        report = r.review({"findings": [{
            "baseline_id": "a", "proof_id": "b", "negative_control_id": "c",
            "impact_observed": True
        }]}, ["finding-readiness-judge"])
        self.assertIsNone(report["confirmed_vulnerabilities"])


if __name__ == "__main__":
    unittest.main()
