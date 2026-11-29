import os
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from crawl import _otp_code, _secret, _wait_for_otp, save_private_json, _safe_route
from model import new_ledger, validate_plan

PLAN = {
 "base_url":"https://lab.example.test",
 "allowed_origins":["https://lab.example.test"],
 "roles":[{"id":"test", "login_url":"/login",
           "username_selector":"#u","password_selector":"#p",
           "submit_selector":"#submit","authenticated_selector":"#menu",
           "username_env":"ARTEX_TEST_BROWSER_USER",
           "password_env":"ARTEX_TEST_BROWSER_PASS"}],
 "protected_paths":["/profile"]
}


class BrowserRunnerTests(unittest.TestCase):
    def test_waits_for_configured_otp_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "code.txt"
            role = {"otp_file_env": "ARTEX_TEST_OTP_FILE"}
            with patch.dict(os.environ, {"ARTEX_TEST_OTP_FILE": str(path)}):
                writer = threading.Timer(0.1, lambda: path.write_text("123456"))
                writer.start()
                try:
                    self.assertEqual(_wait_for_otp(role, 2500), "123456")
                finally:
                    writer.join()

    def test_no_secret_in_invalid_env(self):
        self.assertEqual(_secret({"username_env":"AWS_SECRET_ACCESS_KEY"},"username_env"),"")

    def test_reject_unscoped_route(self):
        ledger=new_ledger(validate_plan(PLAN))
        with self.assertRaises(ValueError):
            _safe_route(ledger,ledger.base,"https://elsewhere.test/dashboard")

    def test_otp_file_reads_only_private_small_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/"otp"
            f.write_text("123456",encoding="utf-8")
            role={"otp_file_env":"ARTEX_TEST_OTP_FILE"}
            old=os.environ.get("ARTEX_TEST_OTP_FILE")
            os.environ["ARTEX_TEST_OTP_FILE"]=str(f)
            try:
                self.assertEqual(_otp_code(role),"123456")
            finally:
                if old is None: os.environ.pop("ARTEX_TEST_OTP_FILE",None)
                else: os.environ["ARTEX_TEST_OTP_FILE"]=old

    def test_checkpoint_does_not_follow_symlink_or_predictable_temp(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            private = root / "private.json"
            private.write_text("PRIVATE_UNCHANGED", encoding="utf-8")
            link = root / "checkpoint.json"
            try:
                link.symlink_to(private)
            except OSError:
                self.skipTest("symlink unavailable")
            with self.assertRaises(ValueError):
                save_private_json(link, {"schema": 1})
            self.assertEqual(private.read_text("utf-8"), "PRIVATE_UNCHANGED")
            link.unlink()
            (root / "checkpoint.json.tmp").write_text("stale", encoding="utf-8")
            save_private_json(link, {"schema": 1})
            self.assertTrue(link.is_file())
            self.assertEqual((root / "checkpoint.json.tmp").read_text("utf-8"),
                             "stale")

    def test_private_metadata_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"assessment-input.json"
            save_private_json(p,{"schema":1,"secure_verdict":None})
            self.assertTrue(p.is_file())
            self.assertIn('"secure_verdict": null',p.read_text("utf-8"))
            self.assertFalse((Path(tmp)/"assessment-input.json.tmp").exists())

if __name__ == "__main__":
    unittest.main()
