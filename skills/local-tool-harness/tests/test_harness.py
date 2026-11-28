import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "scripts" / "harness.py"
spec = importlib.util.spec_from_file_location("harness", MODULE)
h = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = h
spec.loader.exec_module(h)

class ToolHarnessTests(unittest.TestCase):
    def test_catalog_has_23_adapters(self):
        self.assertEqual(len(h.TOOLS), 23)

    def test_dry_run_is_default(self):
        with tempfile.TemporaryDirectory() as d:
            result = h.execute("ruff", Path(d), Path(d) / "out")
            self.assertEqual(result["state"], "dry_run")
            self.assertEqual(result["commands_executed"], 0)

    def test_disallow_arbitrary_tool(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                h.execute("curl", Path(d), Path(d) / "out")

    def test_refuses_symlink_root(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "dir").mkdir()
            (root / "sym").symlink_to(root / "dir", target_is_directory=True)
            with self.assertRaises(ValueError):
                h.planned("ruff", root / "sym")

    def test_invalid_timeout(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                h.execute("ruff", Path(d), Path(d) / "out", timeout=901)

if __name__ == "__main__":
    unittest.main()
