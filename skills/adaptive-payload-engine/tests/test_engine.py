import importlib.util
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "scripts" / "engine.py"
spec = importlib.util.spec_from_file_location("adaptive_payload_engine", MODULE)
engine = importlib.util.module_from_spec(spec)
import sys
sys.modules[spec.name] = engine
spec.loader.exec_module(engine)


class MutationTests(unittest.TestCase):
    def test_multiple_contexts(self):
        for ctx in sorted(engine.CONTEXTS):
            with self.subTest(context=ctx):
                seed = "café Å" if ctx == "unicode-text" else "sample AZ 42"
                values = engine.candidates(seed, ctx, limit=24, depth=2)
                self.assertTrue(values, ctx)
                self.assertEqual(len(values), len({v["encoded"] for v in values}))
                self.assertTrue(all(not v["is_security_finding"] for v in values))

    def test_stable_generation(self):
        a = engine.manifest("SAFE TEST", "url-query", rng_seed=11)
        b = engine.manifest("SAFE TEST", "url-query", rng_seed=11)
        self.assertEqual(a, b)

    def test_depth_bounds(self):
        with self.assertRaises(ValueError):
            engine.candidates("x", "json-string", depth=7)
        with self.assertRaises(ValueError):
            engine.candidates("x", "url-query", limit=1000)

    def test_seed_size(self):
        with self.assertRaises(ValueError):
            engine.candidates("", "form")
        with self.assertRaises(ValueError):
            engine.candidates("x" * 513, "form")

    def test_unknown_context(self):
        with self.assertRaises(ValueError):
            engine.candidates("x", "command")

    def test_local_roundtrip(self):
        values = engine.candidates("A+B space", "form", depth=2)
        self.assertTrue(any(v["local_roundtrip_exact"] for v in values))

    def test_does_not_claim_success(self):
        values = engine.manifest("canary", "json-string")["variants"]
        self.assertTrue(values)
        self.assertFalse(any(v["is_security_finding"] for v in values))

    def test_repeated_difference_not_vulnerability(self):
        report = engine.manifest("canary", "url-query", limit=4)
        target = report["variants"][0]["id"]
        base = {"status": 200, "response_sha256": "a", "content_type": "application/json"}
        changed = {"status": 403, "response_sha256": "b", "content_type": "text/plain"}
        result = engine.score_observations(
            report, {"baseline": [base, base], "variants": {target: [changed, changed]}}
        )
        item = next(v for v in result["ranked_variants"] if v["id"] == target)
        self.assertTrue(item["reproducible_difference"])
        self.assertEqual(item["verdict"], "needs_independent_review")
        self.assertEqual(result["confirmed_vulnerabilities"], 0)

    def test_unstable_control_disables_divergence(self):
        report = engine.manifest("canary", "url-query", limit=4)
        target = report["variants"][0]["id"]
        result = engine.score_observations(report, {
            "baseline": [{"status": 200}, {"status": 201}],
            "variants": {target: [{"status": 500}, {"status": 500}]}
        })
        item = next(v for v in result["ranked_variants"] if v["id"] == target)
        self.assertFalse(item["reproducible_difference"])


if __name__ == "__main__":
    unittest.main()
