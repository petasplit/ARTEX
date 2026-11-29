import importlib.util
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "provider_suite.py"
spec = importlib.util.spec_from_file_location("provider_suite", SCRIPT)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)


def contract(provider):
    return {
        "provider": provider, "environment": "staging",
        "operator_approved": True,
        "browser_plan": {
            "operator_approved_managed_browser": True,
            "base_url": "https://app.lab.example.test",
            "allowed_origins": ["https://app.lab.example.test"],
            "roles": [{
                "id": "member", "login_url": "/login",
                "authenticated_selector": "#menu",
                "username_selector": "#email", "password_selector": "#pass",
                "submit_selector": "#login",
                "username_env": "ARTEX_TEST_T42_USER",
                "password_env": "ARTEX_TEST_T42_PASSWORD",
            }],
            "protected_paths": ["/dashboard"],
        },
    }


class ProviderContractTests(unittest.TestCase):
    def test_all_supported_provider_classes_validate_without_network(self):
        for name in sorted(module.PROVIDERS):
            with self.subTest(provider=name):
                metadata = module.check_contract(contract(name))
                self.assertTrue(metadata["validated"])
                self.assertFalse(metadata["live_authenticated"])
                self.assertEqual(metadata["roles"], 1)

    def test_no_unapproved_or_production_tenants(self):
        for doc in ({**contract("okta"), "environment": "production"},
                    {**contract("keycloak"), "operator_approved": False},
                    contract("not-real-provider")):
            with self.assertRaises(ValueError):
                module.check_contract(doc)

    def test_cli_default_is_offline(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            source = base / "contract.json"
            output = base / "result.json"
            source.write_text(json.dumps(contract("auth0")))
            p = subprocess.run([sys.executable, str(SCRIPT),
                                "--contract", str(source), "--out", str(output)],
                               capture_output=True, text=True, timeout=10)
            self.assertEqual(p.returncode, 0, p.stderr)
            summary = json.loads(output.read_text())
            self.assertFalse(summary["live_authenticated"])
            self.assertIn("contract_sha256", summary)

    def test_staging_execution_needs_independent_contract_and_scope_approval(self):
        raw = json.dumps(contract("keycloak"), sort_keys=True).encode("utf-8")
        metadata = module.check_contract(json.loads(raw))
        valid = {
            "ARTEX_PROVIDER_CONTRACT_SHA256": hashlib.sha256(raw).hexdigest(),
            "ARTEX_PROVIDER_STAGING_ORIGINS": "https://app.lab.example.test",
        }
        module.authorize_staging_execution(raw, metadata, valid)
        for name, altered in (
            ("missing_digest", {**valid, "ARTEX_PROVIDER_CONTRACT_SHA256": ""}),
            ("modified_contract", {**valid,
                "ARTEX_PROVIDER_CONTRACT_SHA256": hashlib.sha256(b"other").hexdigest()}),
            ("unauthorized_origin", {**valid,
                "ARTEX_PROVIDER_STAGING_ORIGINS": "https://other.example.test"}),
            ("wildcard_origin", {**valid,
                "ARTEX_PROVIDER_STAGING_ORIGINS": "*.lab.example.test"}),
        ):
            with self.subTest(case=name), self.assertRaises(ValueError):
                module.authorize_staging_execution(raw, metadata, altered)


if __name__ == "__main__":
    unittest.main()
