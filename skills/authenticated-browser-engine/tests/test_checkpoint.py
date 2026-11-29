import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from checkpoint import plan_digest, incomplete_inventory
from model import validate_plan

PLAN = {
    "base_url": "http://127.0.0.1:8349",
    "allowed_origins": ["http://127.0.0.1:8349"],
    "roles": [{
        "id": "member", "login_url": "/login",
        "authenticated_selector": "#profile",
        "username_selector": "#email", "password_selector": "#password",
        "submit_selector": "button",
        "username_env": "ARTEX_TEST_MEMBER_EMAIL",
        "password_env": "ARTEX_TEST_MEMBER_PASSWORD",
    }],
    "seed_paths": ["/dashboard"],
    "protected_paths": ["/settings"],
    "max_requests": 10,
}


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "assessment-input.json"
        self.config = validate_plan(PLAN)
        self.digest = plan_digest(self.config, PLAN)

    def write(self, **updates):
        report = {
            "schema": 1, "runner": "artex-playwright-python-v1",
            "scope_digest": self.digest,
            "run_status": "interrupted", "coverage_complete": False,
            "generated_at_unix": int(time.time()),
            "request_budget": {"used": 4},
            "routes": [{
                "url": "http://127.0.0.1:8349/settings",
                "requires_auth": True,
                "visited": True, "visited_authenticated": True,
                "role_visits": {"member": {"authenticated": True}},
            }],
        }
        report.update(updates)
        self.path.write_text(json.dumps(report), encoding="utf-8")

    def test_only_inventory_and_budget_recovered(self):
        self.write()
        rows, used = incomplete_inventory(self.path, self.config, self.digest)
        self.assertEqual(used, 4)
        self.assertEqual(rows, [("http://127.0.0.1:8349/settings", True)])
        self.assertNotIn("role_visits", str(rows))

    def test_no_carryover_after_complete(self):
        self.write(coverage_complete=True, run_status="finished")
        self.assertEqual(incomplete_inventory(self.path, self.config, self.digest), ([], 0))

    def test_changed_scope_or_role_rejects(self):
        self.write()
        changed = {**PLAN, "roles": [{**PLAN["roles"][0], "id": "other"}]}
        self.assertNotEqual(plan_digest(validate_plan(changed), changed), self.digest)
        self.assertEqual(incomplete_inventory(self.path, self.config, "0"*64), ([], 0))

    def test_recovery_policy_preserves_default_resume_and_binds_explicit_limits(self):
        explicit = {**PLAN, "max_reauth_per_role": 1}
        self.assertEqual(plan_digest(validate_plan(explicit), explicit), self.digest)
        for limit in (0, 2):
            changed = {**PLAN, "max_reauth_per_role": limit}
            self.assertNotEqual(plan_digest(validate_plan(changed), changed), self.digest)

    def test_invalid_or_expired_or_out_of_scope_rejected(self):
        self.write(generated_at_unix=int(time.time())-90000)
        self.assertEqual(incomplete_inventory(self.path, self.config, self.digest), ([], 0))
        self.write(routes=[{"url":"http://evil.test/"}])
        self.assertEqual(incomplete_inventory(self.path, self.config, self.digest), ([], 0))
        self.write(routes=[{"url":"http://127.0.0.1:8349/settings?token=secret"}])
        self.assertEqual(incomplete_inventory(self.path, self.config, self.digest), ([], 0))
        self.write(request_budget={"used": 200})
        self.assertEqual(incomplete_inventory(self.path, self.config, self.digest), ([], 0))

    def test_symlink_checkpoint_refused(self):
        self.write()
        alias = Path(self.tmp.name) / "alias.json"
        try:
            alias.symlink_to(self.path)
        except OSError:
            self.skipTest("symlink not available")
        self.assertEqual(incomplete_inventory(alias, self.config, self.digest), ([], 0))


if __name__ == "__main__":
    unittest.main()
