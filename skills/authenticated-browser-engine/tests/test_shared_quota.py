import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from shared_quota import SharedQuota, DB_ENV, LIMIT_ENV, TASK_ENV
from model import new_ledger, validate_plan

PLAN = {
    "base_url": "https://lab.example.test",
    "allowed_origins": ["https://lab.example.test"],
    "roles": [{"id": "member", "login_url": "/login",
               "username_selector": "#email", "password_selector": "#pass",
               "submit_selector": "#submit", "authenticated_selector": "#menu",
               "username_env": "ARTEX_TEST_USER",
               "password_env": "ARTEX_TEST_PASS"}],
    "max_requests": 20,
}


class SharedRequestQuotaTests(unittest.TestCase):
    def test_atomic_task_quota_and_independent_tasks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "budget.sqlite"
            quota = SharedQuota(path, 2, 42)
            self.assertTrue(quota.reserve())
            self.assertTrue(quota.reserve())
            self.assertFalse(quota.reserve())
            self.assertTrue(SharedQuota(path, 2, 43).reserve())
            with sqlite3.connect(path) as db:
                rows = dict(db.execute("SELECT task_id, used FROM request_quota"))
            self.assertEqual(rows, {42: 2, 43: 1})

    def test_browser_ledger_charges_only_allowed_requests(self):
        with tempfile.TemporaryDirectory() as tmp:
            q = SharedQuota(Path(tmp) / "quota.sqlite", 1, 9)
            ledger = new_ledger(validate_plan(PLAN))
            ledger.reserve_shared_request = q.reserve
            self.assertFalse(ledger.request("https://outside.test/path"))
            self.assertTrue(ledger.request("https://lab.example.test/api"))
            self.assertFalse(ledger.request("https://lab.example.test/api2"))
            self.assertEqual(ledger.requests, 1)
            self.assertEqual(ledger.denied_requests, 2)

    def test_unset_disabled_and_malformed_fail_closed(self):
        self.assertIsNone(SharedQuota.from_env({}))
        with self.assertRaises(ValueError):
            SharedQuota.from_env({DB_ENV: "/tmp/budget.sqlite"})
        with tempfile.TemporaryDirectory() as tmp:
            env = {DB_ENV: str(Path(tmp) / "quota.sqlite"),
                   LIMIT_ENV: "2", TASK_ENV: "99"}
            self.assertTrue(SharedQuota.from_env(env).reserve())
            for bad in ("0", "-1", "nan", "10000001"):
                with self.assertRaises(ValueError):
                    SharedQuota.from_env({**env, LIMIT_ENV: bad})


if __name__ == "__main__":
    unittest.main()
