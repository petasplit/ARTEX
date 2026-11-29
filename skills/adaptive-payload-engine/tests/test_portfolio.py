import importlib.util
import sys
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "scripts" / "portfolio.py"
spec = importlib.util.spec_from_file_location("payload_portfolio", MODULE)
p = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = p
spec.loader.exec_module(p)


class PortfolioTests(unittest.TestCase):
    def test_no_controls_no_learning(self):
        manifest = {"variants": [
            {"id": "a", "context": "json-string", "sequence": ["json-ascii"], "encoded": "x"},
        ]}
        result = p.allocate(manifest, {}, batch=2)
        self.assertFalse(result["control_quality"]["learning_enabled"])
        self.assertEqual(result["validated_security_findings"], 0)
        self.assertEqual(result["proposed_next_batch"][0]["id"], "a")

    def test_repeatable_controlled_difference(self):
        m = {"variants": [
            {"id": "a", "context": "url-query", "sequence": ["percent-all"], "encoded": "abc"},
            {"id": "b", "context": "url-query", "sequence": ["percent-all"], "encoded": "abcd"},
            {"id": "c", "context": "url-query", "sequence": ["form-encoded"], "encoded": "ab"},
        ]}
        base = {"status": 200, "response_sha256": "same"}
        neg = {"status": 400, "response_sha256": "neg"}
        cand = {"status": 403, "response_sha256": "diff"}
        result = p.allocate(m, {
            "baseline": [base, base], "negative_controls": [neg, neg],
            "variants": {"a": [cand, cand], "b": [cand, cand]},
        })
        self.assertTrue(result["control_quality"]["learning_enabled"])
        self.assertEqual(len(result["equivalence_representatives"]), 1)
        self.assertEqual(result["equivalence_representatives"][0]["representative_id"], "a")
        self.assertEqual(result["validated_security_findings"], 0)

    def test_unstable_negative_control(self):
        m = {"variants": [{"id": "a", "sequence": ["json-ascii"]}]}
        base = {"status": 200}
        result = p.allocate(m, {
            "baseline": [base, base],
            "negative_controls": [{"status": 400}, {"status": 403}],
            "variants": {"a": [{"status": 500}, {"status": 500}]},
        })
        self.assertFalse(result["control_quality"]["learning_enabled"])
        self.assertFalse(result["reviewed"][0]["controlled_difference"])

    def test_batch_bounds(self):
        with self.assertRaises(ValueError):
            p.allocate({"variants": []}, {}, batch=999)

    def test_deterministic_order(self):
        m = {"variants": [
            {"id": "b", "sequence": ["f2"]},
            {"id": "a", "sequence": ["f1"]},
        ]}
        self.assertEqual(p.allocate(m, {}), p.allocate(m, {}))


if __name__ == "__main__":
    unittest.main()
