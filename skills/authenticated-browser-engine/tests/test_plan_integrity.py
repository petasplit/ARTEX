import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
from plan_integrity import APPROVED_PLAN_ENV, verify_approved_plan


class ManagedPlanIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.plan = b'{"allowed_origins":["https://lab.example.test"],"signup":{"enabled":false}}'
        self.digest = hashlib.sha256(self.plan).hexdigest()

    def test_exact_approved_bytes(self):
        verify_approved_plan(self.plan, {APPROVED_PLAN_ENV: self.digest}, required=True)

    def test_mutated_plan_is_rejected(self):
        for tampered in (
            self.plan.replace(b"false", b"true"),
            self.plan.replace(b"lab.example.test", b"another.test"),
            self.plan + b" ",
        ):
            with self.subTest(tampered=tampered[:25]):
                with self.assertRaisesRegex(ValueError, "changed_after_operator"):
                    verify_approved_plan(tampered, {APPROVED_PLAN_ENV: self.digest}, required=True)

    def test_missing_invalid_or_uppercase_digest_rejected(self):
        for candidate in ("", "x" * 64, self.digest.upper(), self.digest + "x"):
            with self.subTest(candidate=candidate[:15]):
                with self.assertRaises(ValueError):
                    verify_approved_plan(self.plan, {APPROVED_PLAN_ENV: candidate}, required=True)

    def test_standalone_unapproved_plan_still_supported(self):
        verify_approved_plan(self.plan, {}, required=False)
        with self.assertRaises(ValueError):
            verify_approved_plan(self.plan, {}, required=True)

    def test_oversized_plan_is_rejected(self):
        with self.assertRaises(ValueError):
            verify_approved_plan(b"A" * ((1 << 20) + 1),
                                 {APPROVED_PLAN_ENV: hashlib.sha256(
                                     b"A" * ((1 << 20) + 1)).hexdigest()},
                                 required=True)

    def test_validate_only_refuses_changed_plan_before_any_browser(self):
        # The CLI must verify approved bytes before parsing and before
        # importing Playwright; this smoke needs no network or Chromium.
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "browser-plan.json"
            file.write_bytes(self.plan.replace(b"false", b"true"))
            env = dict(os.environ, **{APPROVED_PLAN_ENV: self.digest})
            result = subprocess.run(
                [sys.executable, str(SCRIPTS / "crawl.py"),
                 "--plan", str(file), "--out", str(Path(tmp) / "out.json"),
                 "--validate-only"],
                env=env, capture_output=True, text=True, timeout=10,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("operator approval", result.stderr)
            self.assertNotIn("lab.example.test", result.stderr)
            self.assertFalse((Path(tmp) / "out.json").exists())


if __name__ == "__main__":
    unittest.main()
