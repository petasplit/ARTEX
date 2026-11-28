#!/usr/bin/env python3
"""Operator-only staging identity-provider regression harness.

Offline contract validation by default. Live provider tests require ALL of:
a staging-only contract, its explicit operator approval, a separate execution
opt-in, and an enabled task-scoped shared HTTP request quota. No bypasses.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HERE / "authenticated-browser-engine" / "scripts"))
from model import validate_plan
from shared_quota import SharedQuota
from crawl import run, save_private_json

PROVIDERS = {"keycloak", "auth0", "okta", "entra-id", "cognito", "custom"}
MAX_BYTES = 1 << 20


def check_contract(contract: dict) -> dict:
    if not isinstance(contract, dict):
        raise ValueError("contract_object_required")
    if contract.get("provider") not in PROVIDERS:
        raise ValueError("unsupported_provider_class")
    if contract.get("environment") != "staging" or contract.get("operator_approved") is not True:
        raise ValueError("only_explicitly_approved_staging_tenants_allowed")
    plan = contract.get("browser_plan")
    config = validate_plan(plan)
    if not plan.get("operator_approved_managed_browser"):
        raise ValueError("managed_browser_plan_approval_required")
    # The login and callback remain inside the exact authorized origins.
    # IdP origins can only be introduced by approved popup SSO roles.
    return {
        "provider": contract["provider"],
        "environment": "staging",
        "roles": len(config["roles"]),
        "application_origins": sorted(config["origins"]),
        "idp_origins": sorted(config["idp_origins"]),
        "request_limit": config["max_requests"],
        "validated": True,
        "live_authenticated": False,
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--contract", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--execute-staging", action="store_true")
    a = p.parse_args()
    if a.contract.is_symlink() or not a.contract.is_file() or a.contract.stat().st_size > MAX_BYTES:
        p.error("unsafe_or_oversized_contract")
    raw = a.contract.read_bytes()
    contract = json.loads(raw)
    try:
        info = check_contract(contract)
        info["contract_sha256"] = hashlib.sha256(raw).hexdigest()
        if not a.execute_staging:
            save_private_json(a.out, info)
            return
        if os.getenv("ARTEX_PROVIDER_REGRESSION_APPROVED") != "1":
            raise ValueError("operator_execution_opt_in_missing")
        quota = SharedQuota.from_env()
        if quota is None:
            raise ValueError("shared_task_http_quota_is_required")
        if a.out.resolve() == a.contract.resolve():
            raise ValueError("cannot_overwrite_contract")
        report = run(contract["browser_plan"], checkpoint_path=a.out)
        report["provider_contract_sha256"] = info["contract_sha256"]
        report["provider_class"] = info["provider"]
        save_private_json(a.out, report)
    except (ValueError, RuntimeError, KeyError):
        p.error("provider_regression_policy_or_run_incomplete")


if __name__ == "__main__":
    main()
