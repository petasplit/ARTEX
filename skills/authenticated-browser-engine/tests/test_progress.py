import json
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from progress import ProgressRecorder

class ProgressTests(unittest.TestCase):
    def test_bounded_secret_free_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/"browser-progress.json"
            r=ProgressRecorder(out)
            for i in range(70):
                r.record("member", "route_visited", requests=i,
                         discovered=5, visited=i)
            payload=json.loads(out.read_text("utf-8"))
            self.assertEqual(len(payload["events"]),32)
            self.assertEqual(payload["sequence"],70)
            self.assertEqual(payload["state"],"running")
            self.assertNotIn("cookie",str(payload))

    def test_error_input_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            r=ProgressRecorder(Path(d)/"progress.json")
            with self.assertRaises(ValueError):
                r.record("member","password_exposed",requests=1,discovered=1,visited=1)
            with self.assertRaises(ValueError):
                r.record("user@example.com","route_visited",requests=1,discovered=1,visited=1)
            with self.assertRaises(ValueError):
                r.record("member", "route_visited", requests=True, discovered=1, visited=1)

    def test_progress_does_not_write_through_predictable_temp_or_output_link(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            private = root / "private.json"
            private.write_text("PRIVATE_UNCHANGED", encoding="utf-8")
            out = root / "browser-progress.json"
            try:
                out.symlink_to(private)
            except OSError:
                self.skipTest("symlink unavailable")
            with self.assertRaises(ValueError):
                ProgressRecorder(out).record("system", "run_started", requests=0,
                                             discovered=0, visited=0)
            self.assertEqual(private.read_text("utf-8"), "PRIVATE_UNCHANGED")
            out.unlink()
            stale = root / "browser-progress.json.tmp"
            stale.symlink_to(private)
            ProgressRecorder(out).record("system", "run_started", requests=0,
                                         discovered=0, visited=0)
            self.assertEqual(private.read_text("utf-8"), "PRIVATE_UNCHANGED")
            self.assertTrue(stale.is_symlink())
            self.assertEqual(json.loads(out.read_text("utf-8"))["state"], "running")

    def test_interrupted_is_not_finished(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "p.json"
            recorder = ProgressRecorder(path)
            recorder.record("system", "run_interrupted",
                            requests=4, discovered=3, visited=1)
            data = json.loads(path.read_text("utf-8"))
            self.assertEqual(data["state"], "interrupted")
            self.assertNotIn("password", str(data))

    def test_finish(self):
        with tempfile.TemporaryDirectory() as d:
            file=Path(d)/"p.json"
            r=ProgressRecorder(file)
            r.record("system","run_finished",requests=3,discovered=2,visited=1)
            self.assertEqual(json.loads(file.read_text("utf-8"))["state"],"finished")

if __name__ == "__main__":
    unittest.main()
