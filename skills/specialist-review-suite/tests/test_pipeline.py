import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
from pipeline import consolidate, _load_bounded, _save_private


class IntegratedPipelineTests(unittest.TestCase):
    def test_16_specialists_and_incomplete_auth_remain_gaps(self):
        source = {
            "allowed_hosts": ["lab.example.test"],
            "roles_expected": ["member", "admin"],
            "run_status": "interrupted",
            "sessions": [{"role": "member", "state": "authenticated"}],
            "routes": [{"url": "https://lab.example.test/settings",
                        "requires_auth": True, "visited": False,
                        "role_visits": {}}],
            "api_endpoints": [{"url": "https://lab.example.test/api",
                               "method": "GET", "passive_only": True}],
            "request_budget": {"used": 4, "max": 20},
        }
        out = consolidate(source, "0" * 64)
        self.assertEqual(out["schema"], 1)
        self.assertEqual(out["pipeline_schema"], 2)
        self.assertEqual(len(out["roles_executed"]), 16)
        self.assertEqual(out["coverage"]["passive_api_observations"], 1)
        self.assertEqual(out["coverage"]["verified_test_sessions"], 1)
        self.assertIn("authenticated_browser_run_not_finished", out["gaps"])
        self.assertIsNone(out["secure_verdict"])
        self.assertIsNone(out["confirmed_vulnerabilities"])

    def test_review_requires_stable_baselines_and_negative_controls(self):
        source = {"run_status": "finished", "roles_expected": [],
                  "routes": [], "sessions": []}
        manifest = {"variants": [{"id": "a", "sequence": ["form-encoded"],
                                  "encoded": "TEST"}]}
        controls = {"baseline": [{"status": 200, "response_sha256": "a"},
                                 {"status": 200, "response_sha256": "a"}],
                    "negative_controls": [{"status": 200, "response_sha256": "b"},
                                          {"status": 200, "response_sha256": "b"}],
                    "variants": {}}
        out = consolidate(source, "1" * 64, manifest, controls)
        self.assertEqual(out["mutation_portfolio"]["validated_security_findings"], 0)
        self.assertTrue(out["mutation_portfolio"]["control_quality"]["learning_enabled"])
        self.assertEqual(len(out["mutation_portfolio"]["proposed_next_batch"]), 1)

    def test_private_evidence_and_symlink_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "assessment-input.json"
            b = Path(tmp) / "specialist-review.json"
            raw = b'{"schema":1,"allowed_hosts":["lab.example.test"]}'
            a.write_bytes(raw)
            doc, digest = _load_bounded(a, 4096)
            self.assertEqual(doc["schema"], 1)
            self.assertEqual(digest, hashlib.sha256(raw).hexdigest())
            _save_private(b, {"schema": 1, "secret": None})
            self.assertEqual(json.loads(b.read_text())["secret"], None)
            link = Path(tmp) / "linked.json"
            try:
                link.symlink_to(a)
            except OSError:
                self.skipTest("symlink not available")
            with self.assertRaises(ValueError):
                _load_bounded(link, 4096)
            with self.assertRaises(ValueError):
                _save_private(link, {})

    def test_cli_auto_loads_local_mutation_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "assessment-input.json").write_text(json.dumps({
                "schema": 1, "run_status": "finished",
                "allowed_hosts": ["lab.example.test"],
                "routes": [], "sessions": [],
            }))
            (root / "mutation-manifest.json").write_text(json.dumps({
                "variants": [{"id": "safe", "sequence": ["json-literal"],
                              "encoded": "\"CANARY\""}],
            }))
            (root / "response-observations.json").write_text(json.dumps({
                "baseline": [{"status": 200}, {"status": 200}],
                "negative_controls": [{"status": 404}, {"status": 404}],
                "variants": {},
            }))
            completed = subprocess.run(
                [sys.executable, str(SCRIPTS / "pipeline.py"),
                 "--input", str(root / "assessment-input.json"),
                 "--out", str(root / "specialist-review.json")],
                capture_output=True, text=True, timeout=10)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            report = json.loads((root / "specialist-review.json").read_text())
            self.assertEqual(report["pipeline"], "artex-coordinated-offline-v1")
            self.assertEqual(len(report["mutation_portfolio"]["proposed_next_batch"]), 1)
            self.assertIn("mutation_manifest", report["inputs_sha256"])


if __name__ == "__main__":
    unittest.main()
