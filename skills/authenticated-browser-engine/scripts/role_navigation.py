"""Bounded navigation/recovery orchestration, injected browser callbacks only.

All navigation still uses the caller's scoped browser and request quota.
The helper does not read credentials, create accounts or launch processes.
"""
from __future__ import annotations

import time


def explore_role(page, role, ledger, config, pending, *, emit, renew,
                 canonical_current, visible, collect_links, safe_discovered,
                 discovery_approved, cap_links, timeout_ms):
    name = role["id"]
    pending = list(dict.fromkeys(pending))
    seen = set()
    attempts = 0
    metrics = ledger.session_recovery.setdefault(name, {
        "expiries": 0, "attempts": 0, "succeeded": 0, "exhausted": 0,
    })
    while pending and attempts < config["max_pages_per_role"]:
        if ledger.requests >= ledger.max_requests:
            ledger.mark_session(name, "blocked", "request_budget_exhausted")
            emit(name, "role_blocked", "request_budget_exhausted")
            return
        url = pending.pop(0)
        if url in seen:
            continue
        seen.add(url)
        attempts += 1
        try:
            try:
                response = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                current = canonical_current(page.url)
                status = response.status if response is not None else 0
                authenticated = visible(page, role["authenticated_selector"], 800)
            except Exception as exc:
                label = type(exc).__name__.lower()
                reason = "browser_connection_interrupted" if any(
                    part in label for part in ("targetclosed", "connectionclosed", "browserclosed")) else "navigation_failed"
                ledger.navigation_failure(name, url, reason)
                if reason == "browser_connection_interrupted":
                    ledger.mark_session(name, "blocked", reason)
                    emit(name, "role_blocked", reason)
                    return
                continue

            # Check authentication before skipping redirects or error responses.
            # A 403 with a valid marker is a denial, not evidence of expiry.
            if status == 401 or (200 <= status < 400 and not authenticated):
                metrics["expiries"] += 1
                ledger.invalidate_session(name, "auth_marker_missing_after_navigation")
                ledger.navigation_failure(name, url, "auth_marker_missing_after_navigation")
                emit(name, "session_expired", "auth_marker_missing_after_navigation")
                if metrics["attempts"] >= config["max_reauth_per_role"]:
                    metrics["exhausted"] += 1
                    ledger.mark_session(name, "blocked", "session_reauth_limit_reached")
                    emit(name, "role_blocked", "session_reauth_limit_reached")
                    return
                if ledger.requests >= ledger.max_requests:
                    ledger.mark_session(name, "blocked", "request_budget_exhausted")
                    emit(name, "role_blocked", "request_budget_exhausted")
                    return
                metrics["attempts"] += 1
                emit(name, "session_reauth_started")
                renewed = renew()
                if renewed is None or ledger.sessions.get(name, {}).get("state") != "authenticated":
                    if ledger.sessions.get(name, {}).get("state") != "blocked":
                        ledger.mark_session(name, "blocked", "session_reauth_failed")
                    emit(name, "role_blocked", ledger.sessions.get(name, {}).get("blocker", "session_reauth_failed"))
                    return
                page = renewed
                metrics["succeeded"] += 1
                emit(name, "session_reauthenticated")
                # All earlier credit for this role was invalidated. Revisit its
                # already-authorized inventory within the original page budget.
                pending = list(dict.fromkeys([url, *sorted(seen - {url}), *pending]))
                seen.clear()
                continue

            if current != url:
                ledger.navigation_failure(name, url, "navigation_redirected")
                continue
            if not 200 <= status < 400:
                ledger.navigation_failure(name, url, "http_status_rejected")
                continue
            ledger.visit(name, current, authenticated=True)
            for href in collect_links(page, cap_links):
                normalized = ledger.discover(href, protected=True)
                if (discovery_approved and normalized and safe_discovered(normalized)
                        and normalized not in seen and normalized not in pending):
                    pending.append(normalized)
            emit(name, "route_visited")
        finally:
            # Error/redirect paths consume pacing just like successful visits.
            time.sleep(config["min_delay_ms"] / 1000)
    if any(url not in seen for url in pending):
        ledger.mark_session(name, "blocked", "page_budget_exhausted")
        emit(name, "role_blocked", "page_budget_exhausted")
