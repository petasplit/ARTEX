import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from checkpoint import plan_digest, incomplete_inventory, exclusive_checkpoint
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
        self.write(request_budget=[])
        self.assertEqual(incomplete_inventory(self.path, self.config, self.digest), ([], 0))
        self.write(routes=[{"url": "http://127.0.0.1:8349/settings", "requires_auth": "yes"}])
        self.assertEqual(incomplete_inventory(self.path, self.config, self.digest), ([], 0))

    def test_symlink_checkpoint_refused(self):
        self.write()
        alias = Path(self.tmp.name) / "alias.json"
        try:
            alias.symlink_to(self.path)
        except OSError:
            self.skipTest("symlink not available")
        self.assertEqual(incomplete_inventory(alias, self.config, self.digest), ([], 0))

    def test_checkpoint_lock_blocks_another_process_and_recovers(self):
        script = ("import sys\nfrom pathlib import Path\n"
                  "from checkpoint import exclusive_checkpoint\n"
                  "with exclusive_checkpoint(Path(sys.argv[1])):\n    pass\n")
        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "scripts")
        def child():
            return subprocess.run([sys.executable, "-c", script, str(self.path)],
                                  env=env, capture_output=True, text=True, timeout=5)
        with exclusive_checkpoint(self.path):
            self.assertEqual(child().returncode, 1)
            self.assertFalse(self.path.exists())
        self.assertEqual(child().returncode, 0)
        self.assertTrue((self.path.parent / ".browser-assessment.lock").exists())

    def test_lock_releases_after_exception_and_rejects_symlink(self):
        with self.assertRaisesRegex(ValueError, "simulated_failure"):
            with exclusive_checkpoint(self.path):
                raise ValueError("simulated_failure")
        with exclusive_checkpoint(self.path):
            pass
        alias = self.path.parent / "alias.json"
        alias.symlink_to(self.path)
        with self.assertRaisesRegex(RuntimeError, "browser_checkpoint_path_is_symlink"):
            with exclusive_checkpoint(alias):
                pass

    def test_lock_file_symlink_rejected(self):
        marker = self.path.parent / "private.txt"
        marker.write_text("keep", encoding="utf-8")
        (self.path.parent / ".browser-assessment.lock").symlink_to(marker)
        with self.assertRaisesRegex(RuntimeError, "browser_checkpoint_lock_unavailable"):
            with exclusive_checkpoint(self.path):
                pass
        self.assertEqual(marker.read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
