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
