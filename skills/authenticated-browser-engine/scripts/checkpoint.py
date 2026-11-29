"""Privacy-bounded authenticated browser checkpoint continuity.

Only route inventory, never visited/authenticated credits, is reusable after
an incomplete run. The snapshot is bound to the exact scope, roles and
navigation policy, and request budget is cumulative within that intent.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from model import canonical


def plan_digest(config: dict, plan: dict) -> str:
    shape = {
        "base": config["base"],
        "origins": sorted(config["origins"]),
        "idp_origins": sorted(config["idp_origins"]),
        "roles": sorted(str(r["id"]) for r in config["roles"]),
        "protected": sorted(canonical(p, config["base"], config["origins"])
                            for p in config["protected_paths"]),
        "seeds": sorted(canonical(p, config["base"], config["origins"])
                        for p in config["seed_paths"]),
        "max_requests": config["max_requests"],
        "discovery_approved": plan.get("crawl_discovered_links") is True
            and plan.get("operator_approved_link_navigation") is True,
    }
    # Keep legacy inventory/request counters compatible with the bounded
    # default. Only inventory is reusable; old authentication credit is not.
    if config["max_reauth_per_role"] != 1:
        shape["max_reauth_per_role"] = config["max_reauth_per_role"]
    raw = json.dumps(shape, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def incomplete_inventory(path: Path, config: dict, digest: str) -> tuple[list[tuple[str, bool]], int]:
    """Return (same-origin route inventory, previously used requests) or no data.

    A completed report, a changed plan/scope or an expired checkpoint does not
    contribute any previous coverage evidence.
    """
    if path.is_symlink():
        return [], 0
    try:
        st = path.stat()
        if not path.is_file() or st.st_size < 2 or st.st_size > (2 << 20):
            return [], 0
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return [], 0
        if (data.get("schema") != 1 or
                data.get("runner") != "artex-playwright-python-v1" or
                data.get("scope_digest") != digest or
                data.get("run_status") not in ("running", "interrupted", "finished") or
                data.get("coverage_complete") is not False):
            return [], 0
        stamp = data.get("generated_at_unix")
        now = int(time.time())
        if not isinstance(stamp, int) or stamp < now - 86400 or stamp > now + 300:
            return [], 0
        budget = data.get("request_budget", {})
        used = budget.get("used")
        if (not isinstance(used, int) or isinstance(used, bool) or
                used < 0 or used > config["max_requests"]):
            return [], 0
        rows = data.get("routes")
        if not isinstance(rows, list) or len(rows) > 240:
            return [], 0
        inventory = []
        found = set()
        for row in rows:
            if not isinstance(row, dict):
                return [], 0
            raw = row.get("url")
            if not isinstance(raw, str):
                return [], 0
            safe = canonical(raw, config["base"], config["origins"])
            # Do not accept secret-bearing query strings or noncanonical paths
            # even if the canonicalizer could remove those values.
            if safe is None or safe != raw:
                return [], 0
            if safe in found:
                continue
            found.add(safe)
            inventory.append((safe, row.get("requires_auth") is True))
        return inventory, used
    except (OSError, ValueError, TypeError, UnicodeError):
        return [], 0
