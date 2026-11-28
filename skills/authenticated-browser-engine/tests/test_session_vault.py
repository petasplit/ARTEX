import base64
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from session_vault import SessionVaultError, store, restore, discard

BASE = "https://app.example.test/"
ORIGINS = {"https://app.example.test"}
STATE = {
    "cookies": [{"name":"test_session", "value":"PRIVATE_TEST_COOKIE", "domain":"app.example.test", "path":"/"}],
    "origins": [{"origin":"https://app.example.test", "localStorage":[{"name":"x", "value":"secret"}]}],
}


class VaultTests(unittest.TestCase):
    def setUp(self):
        try:
            import cryptography  # noqa: F401
        except ImportError:
            self.skipTest("cryptography must be installed for vault tests")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name) / "vault"
        self.key = base64.b64encode(b"A" * 32).decode()
        self.env = patch.dict(os.environ, {"ARTEX_BROWSER_VAULT_KEY": self.key})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_secrets_encrypted_role_specific(self):
        store(self.folder, BASE, ORIGINS, "member", STATE)
        content = list(self.folder.glob("*.vault"))[0].read_bytes()
        self.assertNotIn(b"PRIVATE_TEST_COOKIE", content)
        self.assertNotIn(b"secret", content)
        self.assertEqual(restore(self.folder, BASE, ORIGINS, "member"), STATE)
        self.assertIsNone(restore(self.folder, BASE, ORIGINS, "admin"))

    def test_stale_temp_file_does_not_break_encrypted_save(self):
        self.folder.mkdir(parents=True, exist_ok=True)
        # A previous process could be terminated before removing this file.
        leftover = self.folder / ("session-" +
            __import__("hashlib").sha256(b"member").hexdigest()[:24] + ".vault.tmp")
        leftover.write_text("STALE", encoding="utf-8")
        store(self.folder, BASE, ORIGINS, "member", STATE)
        self.assertEqual(restore(self.folder, BASE, ORIGINS, "member"), STATE)
        self.assertEqual(leftover.read_text("utf-8"), "STALE")

    def test_scope_aad_refuses_cross_origin(self):
        store(self.folder, BASE, ORIGINS, "member", STATE)
        with self.assertRaises(SessionVaultError):
            restore(self.folder, BASE, {"https://app.example.test", "https://other.example.test"}, "member")

    def test_expiration_and_wrong_key(self):
        store(self.folder, BASE, ORIGINS, "member", STATE, ttl_seconds=60)
        with patch.dict(os.environ, {"ARTEX_BROWSER_VAULT_KEY": base64.b64encode(b"B" * 32).decode()}):
            with self.assertRaises(SessionVaultError):
                restore(self.folder, BASE, ORIGINS, "member")
        with patch("session_vault.time.time", return_value=10**10):
            self.assertIsNone(restore(self.folder, BASE, ORIGINS, "member"))

    def test_missing_key_fails_closed(self):
        with patch.dict(os.environ, {"ARTEX_BROWSER_VAULT_KEY": ""}):
            with self.assertRaises(SessionVaultError):
                store(self.folder, BASE, ORIGINS, "member", STATE)

    def test_symlink_vault_refused(self):
        another = Path(self.tmp.name) / "real"
        another.mkdir()
        link = Path(self.tmp.name) / "link"
        try:
            link.symlink_to(another, target_is_directory=True)
        except OSError:
            self.skipTest("symlink unavailable")
        with self.assertRaises(SessionVaultError):
            store(link, BASE, ORIGINS, "member", STATE)

    def test_discard(self):
        store(self.folder, BASE, ORIGINS, "member", STATE)
        discard(self.folder, "member")
        self.assertIsNone(restore(self.folder, BASE, ORIGINS, "member"))

    def test_key_size(self):
        with patch.dict(os.environ, {"ARTEX_BROWSER_VAULT_KEY": base64.b64encode(b"short").decode()}):
            with self.assertRaises(SessionVaultError):
                store(self.folder, BASE, ORIGINS, "member", STATE)

if __name__ == "__main__":
    unittest.main()
