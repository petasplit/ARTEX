#!/usr/bin/env python3
"""Offline, deterministic specialist reviews of authorized assessment metadata.

No network calls or model invocation. Missing evidence yields a gap, never a
'secure' verdict. The roles are real functions, not simulated parallel LLMs.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

MAX_INPUT_BYTES = 4 << 20
ROLE_IDS = (
    "scope-guardian", "authentication-auditor", "route-coverage-analyst",
    "js-surface-auditor", "negative-control-reviewer", "mutation-quality-reviewer",
    "evidence-provenance-auditor", "finding-readiness-judge",
    "session-continuity-auditor", "rate-budget-auditor",
    "regression-auditor", "report-integrity-reviewer",
)


def _list(data: dict, key: str) -> list:
    x = data.get(key, [])
    return x if isinstance(x, list) else []


def check_scope(doc: dict) -> dict:
    allowed = {str(x).lower() for x in _list(doc, "allowed_hosts") if isinstance(x, str)}
    external = []
    for item in _list(doc, "routes"):
        if not isinstance(item, dict):
            continue
        try:
            u = urlsplit(str(item.get("url", "")))
        except ValueError:
            external.append("malformed_url")
            continue
        if u.scheme not in ("https", "http") or not u.hostname or u.hostname.lower() not in allowed:
            external.append(str(u.hostname or "invalid")[:80])
    return {"status": "gap" if external or not allowed else "reviewed",
            "gaps": ["missing_allowed_hosts"] if not allowed else [],
            "blockers": ["out_of_scope_or_invalid_route:" + n for n in sorted(set(external))[:12]]}


def check_auth(doc: dict) -> dict:
    sessions = [s for s in _list(doc, "sessions") if isinstance(s, dict)]
    authorized = [s for s in sessions if s.get("state") == "authenticated"]
    blockers = [str(s.get("blocker", "unknown")) for s in sessions if s.get("state") in ("blocked", "expired")]
    gaps = ["no_authenticated_session_verified"] if not authorized else []
    return {"status": "gap" if gaps or blockers else "reviewed",
            "gaps": gaps, "blockers": blockers[:12],
            "metrics": {"sessions": len(sessions), "authenticated": len(authorized)}}


def check_routes(doc: dict) -> dict:
    routes = [r for r in _list(doc, "routes") if isinstance(r, dict)]
    missing = [str(r.get("url", "?"))[:120] for r in routes if r.get("discovered") and not r.get("visited")]
    protected = [r for r in routes if r.get("requires_auth")]
    expected_roles = [r for r in _list(doc, "roles_expected") if isinstance(r, str)]
    gaps = ["unvisited:" + p for p in missing[:15]]
    missing_matrix = 0
    if expected_roles:
        for route in protected:
            visits = route.get("role_visits", {})
            if not isinstance(visits, dict):
                visits = {}
            for role in expected_roles:
                row = visits.get(role, {})
                if not isinstance(row, dict) or row.get("authenticated") is not True:
                    missing_matrix += 1
                    if len(gaps) < 35:
                        gaps.append("authenticated_role_visit_missing:" + role + ":" +
                                    str(route.get("url", "?"))[:80])
    else:
        for route in protected:
            if not route.get("visited_authenticated"):
                missing_matrix += 1
                gaps.append("authenticated_visit_missing:" + str(route.get("url", "?"))[:80])
    if not routes:
        gaps.append("no_route_inventory")
    return {"status": "gap" if gaps else "reviewed", "gaps": gaps, "blockers": [],
            "metrics": {"routes": len(routes), "unvisited": len(missing),
                        "protected_unverified": missing_matrix,
                        "declared_roles": len(expected_roles)}}


def check_js(doc: dict) -> dict:
    discovered = [s for s in _list(doc, "js_endpoints") if isinstance(s, dict)]
    gaps = ["js_discovery_without_browser_confirmation"] if discovered and not any(x.get("visited") for x in discovered) else []
    return {"status": "gap" if gaps else "reviewed", "gaps": gaps, "blockers": [],
            "metrics": {"discovered": len(discovered)}}


def check_controls(doc: dict) -> dict:
    b = [s for s in _list(doc, "baseline") if isinstance(s, dict)]
    control = [s for s in _list(doc, "negative_controls") if isinstance(s, dict)]
    stable = len(b) >= 2 and len({(x.get("status"), x.get("response_sha256")) for x in b}) == 1
    gaps = []
    if not stable:
        gaps.append("baseline_not_repeatably_stable")
    if not control:
        gaps.append("negative_control_missing")
    return {"status": "gap" if gaps else "reviewed", "gaps": gaps, "blockers": [],
            "metrics": {"baseline_samples": len(b), "negative_controls": len(control)}}


def check_mutations(doc: dict) -> dict:
    mutations = [m for m in _list(doc, "variants") if isinstance(m, dict)]
    unsafe_claims = [m for m in mutations if m.get("is_security_finding") is True]
    gaps = ["no_mutation_manifest"] if not mutations else []
    gaps.extend(["unreviewed_exploit_claim"] if unsafe_claims else [])
    return {"status": "gap" if gaps else "reviewed", "gaps": gaps, "blockers": [],
            "metrics": {"variants": len(mutations),
                        "local_roundtrips": sum(x.get("local_roundtrip_exact") is True for x in mutations)}}


def check_provenance(doc: dict) -> dict:
    items = [x for x in _list(doc, "artifacts") if isinstance(x, dict)]
    missing = sum(not re.fullmatch(r"[0-9a-f]{64}", str(x.get("sha256", ""))) for x in items)
    gaps = ["missing_or_invalid_artifact_hash"] if missing else []
    if not items:
        gaps.append("no_artifact_inventory")
    return {"status": "gap" if gaps else "reviewed", "gaps": gaps, "blockers": [],
            "metrics": {"artifacts": len(items), "invalid_hashes": missing}}


def check_findings(doc: dict) -> dict:
    findings = [x for x in _list(doc, "findings") if isinstance(x, dict)]
    unverified = [x for x in findings if not (
        x.get("baseline_id") and x.get("proof_id") and
        x.get("negative_control_id") and x.get("impact_observed") is True
    )]
    gaps = ["findings_need_independent_evidence:" + str(len(unverified))] if unverified else []
    return {"status": "gap" if gaps else "reviewed", "gaps": gaps, "blockers": [],
            "metrics": {"candidates": len(findings), "needs_review": len(unverified)},
            "note": "Metadata completeness is not independent vulnerability validation"}


def check_sessions(doc: dict) -> dict:
    snapshots = [s for s in _list(doc, "session_snapshots") if isinstance(s, dict)]
    stale = sum(x.get("restored") is False or x.get("still_authenticated") is False for x in snapshots)
    gaps = ["session_restore_unverified"] if not snapshots else []
    if stale:
        gaps.append("session_restore_failed:" + str(stale))
    return {"status": "gap" if gaps else "reviewed", "gaps": gaps, "blockers": []}


def check_budget(doc: dict) -> dict:
    budget = doc.get("request_budget", {})
    if not isinstance(budget, dict):
        budget = {}
    used = budget.get("used")
    max_calls = budget.get("max")
    gaps = []
    if not isinstance(used, int) or not isinstance(max_calls, int) or max_calls < 1:
        gaps.append("network_budget_unverified")
    elif used > max_calls:
        gaps.append("network_budget_exceeded")
    return {"status": "gap" if gaps else "reviewed", "gaps": gaps, "blockers": []}


def check_regression(doc: dict) -> dict:
    runs = [r for r in _list(doc, "regressions") if isinstance(r, dict)]
    failures = [r for r in runs if r.get("passed") is False]
    gaps = ["no_regression_results"] if not runs else []
    if failures:
        gaps.append("regression_failures:" + str(len(failures)))
    return {"status": "gap" if gaps else "reviewed", "gaps": gaps, "blockers": []}


def check_report(doc: dict) -> dict:
    sections = doc.get("report_sections")
    expected = {"scope", "reproduction", "controls", "impact", "limitations"}
    missing = sorted(expected - set(sections)) if isinstance(sections, list) else sorted(expected)
    return {"status": "gap" if missing else "reviewed",
            "gaps": ["report_section_missing:" + x for x in missing],
            "blockers": []}


ROLES = {
    "scope-guardian": check_scope,
    "authentication-auditor": check_auth,
    "route-coverage-analyst": check_routes,
    "js-surface-auditor": check_js,
    "negative-control-reviewer": check_controls,
    "mutation-quality-reviewer": check_mutations,
    "evidence-provenance-auditor": check_provenance,
    "finding-readiness-judge": check_findings,
    "session-continuity-auditor": check_sessions,
    "rate-budget-auditor": check_budget,
    "regression-auditor": check_regression,
    "report-integrity-reviewer": check_report,
}


def review(doc: dict, selected: list[str] | None = None) -> dict:
    if not isinstance(doc, dict):
        raise ValueError("input must be JSON object")
    selected = selected or list(ROLE_IDS)
    unknown = set(selected) - set(ROLES)
    if unknown:
        raise ValueError("unknown roles: " + ", ".join(sorted(unknown)))
    results = {name: ROLES[name](doc) for name in selected}
    gaps = list(dict.fromkeys(g for x in results.values() for g in x.get("gaps", [])))
    blockers = list(dict.fromkeys(g for x in results.values() for g in x.get("blockers", [])))
    return {
        "schema": 1,
        "roles_executed": list(results),
        "results": results,
        "status": "review_needed" if gaps or blockers else "metadata_reviewed",
        "gaps": gaps[:60],
        "blockers": blockers[:40],
        "secure_verdict": None,
        "confirmed_vulnerabilities": None,
        "next_actions": gaps[:12] + blockers[:6],
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--roles", nargs="*", choices=ROLE_IDS)
    a = p.parse_args()
    if a.input.stat().st_size > MAX_INPUT_BYTES:
        p.error("input exceeds 4 MiB")
    source = a.input.read_bytes()
    doc = json.loads(source)
    result = review(doc, a.roles)
    result["input_sha256"] = hashlib.sha256(source).hexdigest()
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n", "utf-8")


if __name__ == "__main__":
    main()
