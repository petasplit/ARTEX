#!/usr/bin/env python3
"""Sanitize an operator-owned browser HAR into ARTEX specialist input.

No network or browser interactions. HAR often contains private credentials:
read it locally, export metadata only, and never put the raw HAR in Git.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

MAX_HAR = 64 << 20


def _clean_url(raw: str, allowed: set[str]) -> tuple[str, str] | None:
    try:
        parts = urlsplit(raw)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    host = parts.hostname.lower()
    if host not in allowed:
        return None
    port = f":{parts.port}" if parts.port else ""
    path = parts.path or "/"
    if len(path) > 1024:
        path = path[:1024]
    return (host, f"{parts.scheme}://{host}{port}{path}")


def export(har: dict, allowed_hosts: list[str], *,
           route_visits: list[dict] | None = None,
           sessions: list[dict] | None = None) -> dict:
    allowed = {h.strip().lower() for h in allowed_hosts if h.strip()}
    if not allowed:
        raise ValueError("at least one exact allowed host is required")
    entries = har.get("log", {}).get("entries", [])
    if not isinstance(entries, list):
        raise ValueError("invalid HAR entries")
    metadata = defaultdict(lambda: {"methods": set(), "statuses": set(), "network_count": 0})
    for entry in entries[:10000]:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request", {})
        res = entry.get("response", {})
        if not isinstance(req, dict) or not isinstance(res, dict):
            continue
        parsed = _clean_url(str(req.get("url", "")), allowed)
        if parsed is None:
            continue
        _, url = parsed
        record = metadata[url]
        record["network_count"] += 1
        record["methods"].add(str(req.get("method", "GET")).upper()[:12])
        code = res.get("status")
        if isinstance(code, int):
            record["statuses"].add(code)
    validated_visits = {}
    for item in route_visits or []:
        if not isinstance(item, dict):
            continue
        parsed = _clean_url(str(item.get("url", "")), allowed)
        if parsed is None:
            continue
        _, url = parsed
        # Operator-supplied visit evidence is separate from the raw HAR.
        if item.get("navigation_observed") is True:
            validated_visits[url] = {
                "visited": True,
                "visited_authenticated": item.get("authenticated_test_role") is True,
            }
    routes = []
    for url, meta in sorted(metadata.items()):
        visit = validated_visits.get(url, {})
        routes.append({
            "url": url,
            "discovered": True,
            "visited": visit.get("visited", False),
            "visited_authenticated": visit.get("visited_authenticated", False),
            "network_observed": True,
            "network_count": meta["network_count"],
            "methods": sorted(meta["methods"]),
            "observed_statuses": sorted(meta["statuses"]),
            "requires_auth": False,
        })
    # Include explicitly verified navigations not present in HAR.
    for url, visit in validated_visits.items():
        if url not in metadata:
            routes.append({
                "url": url, "discovered": True, "visited": True,
                "visited_authenticated": visit["visited_authenticated"],
                "network_observed": False, "requires_auth": False,
            })
    clean_sessions = []
    for session in sessions or []:
        if not isinstance(session, dict):
            continue
        role = str(session.get("role", "unknown"))[:60]
        verified = session.get("authenticated_checked") is True
        clean_sessions.append({
            "role": role,
            "state": "authenticated" if verified else "unknown",
            "blocker": str(session.get("blocker", ""))[:120] if not verified else "",
        })
    return {
        "schema": 1, "allowed_hosts": sorted(allowed),
        "routes": sorted(routes, key=lambda x: x["url"]),
        "sessions": clean_sessions,
        "artifacts": [], "baseline": [], "negative_controls": [],
        "findings": [], "request_budget": {},
        "provenance": "sanitized_har_and_explicit_navigation_evidence",
        "assessment_verdict": None,
        "limitations": [
            "HAR network traffic is discovery evidence, not page-navigation coverage",
            "Cookie and token values were not exported",
            "Authenticated state is unknown without independent session checks",
        ],
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--har", type=Path, required=True)
    p.add_argument("--allowed-host", action="append", required=True)
    p.add_argument("--visits", type=Path)
    p.add_argument("--sessions", type=Path)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    if a.har.stat().st_size > MAX_HAR:
        p.error("HAR exceeds 64 MiB")
    har_bytes = a.har.read_bytes()
    har = json.loads(har_bytes)
    visits = json.loads(a.visits.read_text("utf-8")) if a.visits else []
    sessions = json.loads(a.sessions.read_text("utf-8")) if a.sessions else []
    result = export(har, a.allowed_host, route_visits=visits, sessions=sessions)
    result["raw_har_sha256"] = hashlib.sha256(har_bytes).hexdigest()
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(result, indent=2, ensure_ascii=True) + "\n", "utf-8")


if __name__ == "__main__":
    main()
