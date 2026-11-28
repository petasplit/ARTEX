#!/usr/bin/env python3
"""Bounded Playwright browser navigation with role-specific authentication evidence.

Install separately: python -m pip install playwright; python -m playwright install chromium
Only user-authorized test accounts and explicit origins may be used.
Never bypass CAPTCHA, MFA or an IdP challenge. No raw HAR/credentials are saved.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import time

from model import MAX_LINKS_PER_PAGE, canonical, new_ledger, validate_plan


def _secret(role: dict, field: str) -> str:
    env_name = role.get(field, "")
    if not env_name or not str(env_name).startswith("ARTEX_TEST_"):
        return ""
    return os.environ.get(env_name, "")


def _otp_code(role: dict) -> str:
    inline = _secret(role, "otp_env")
    if inline:
        return inline.strip()[:24]
    filename = _secret(role, "otp_file_env")
    if not filename:
        return ""
    path = Path(filename)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 128:
        return ""
    return path.read_text(encoding="utf-8").strip()[:24]


def _visible(page, selector: str, timeout_ms: int = 1200) -> bool:
    if not selector:
        return False
    try:
        page.locator(selector).first.wait_for(state="visible", timeout=timeout_ms)
        return True
    except Exception:
        return False


def _safe_route(ledger, base: str, raw: str) -> str:
    url = canonical(raw, base, ledger.origins)
    if url is None:
        raise ValueError("route outside explicitly allowed origins")
    return url


def _login(page, role: dict, ledger, base: str, timeout_ms: int) -> bool:
    name = role["id"]
    email = _secret(role, "username_env")
    password = _secret(role, "password_env")
    if not email or not password:
        ledger.mark_session(name, "blocked", "test_credentials_missing")
        return False

    # Optional operator-authorized creation of exactly one test account. No retry.
    signup = role.get("signup")
    if isinstance(signup, dict) and signup.get("enabled") is True:
        if signup.get("operator_approved") is not True:
            ledger.mark_session(name, "blocked", "test_signup_not_approved")
            return False
        try:
            signup_url = _safe_route(ledger, base, signup["url"])
            page.goto(signup_url, wait_until="domcontentloaded", timeout=timeout_ms)
            for selector_key, value in (
                ("username_selector", email),
                ("password_selector", password),
            ):
                page.locator(signup[selector_key]).first.fill(value, timeout=timeout_ms)
            if _visible(page, role.get("captcha_selector", ""), 500):
                ledger.mark_session(name, "blocked", "captcha_requires_operator")
                return False
            page.locator(signup["submit_selector"]).first.click(timeout=timeout_ms)
        except Exception:
            ledger.mark_session(name, "blocked", "test_signup_failed")
            return False

    try:
        login_url = _safe_route(ledger, base, role["login_url"])
        page.goto(login_url, wait_until="domcontentloaded", timeout=timeout_ms)
        if _visible(page, role.get("captcha_selector", ""), 500):
            ledger.mark_session(name, "blocked", "captcha_requires_operator")
            return False
        page.locator(role["username_selector"]).first.fill(email, timeout=timeout_ms)
        page.locator(role["password_selector"]).first.fill(password, timeout=timeout_ms)
        page.locator(role["submit_selector"]).first.click(timeout=timeout_ms)
        otp_selector = role.get("otp_selector", "")
        if otp_selector and _visible(page, otp_selector, 1800):
            code = _otp_code(role)
            if not code:
                ledger.mark_session(name, "blocked", "otp_requires_operator")
                return False
            page.locator(otp_selector).first.fill(code, timeout=timeout_ms)
            otp_submit = role.get("otp_submit_selector")
            if otp_submit:
                page.locator(otp_submit).first.click(timeout=timeout_ms)
        if not _visible(page, role["authenticated_selector"], timeout_ms):
            ledger.mark_session(name, "blocked", "authenticated_marker_not_verified")
            return False
        ledger.mark_session(name, "authenticated")
        return True
    except Exception:
        ledger.mark_session(name, "blocked", "login_navigation_or_selector_failed")
        return False


_EXCLUDED_ACTION_SEGMENTS = frozenset({
    "logout", "signout", "delete", "destroy", "remove", "pay",
    "purchase", "checkout", "revoke", "terminate", "unsubscribe", "cancel"
})


def _safe_discovered_navigation(url: str) -> bool:
    # A GET navigation can still cause state changes on badly designed sites.
    # Skip action-shaped paths even with general discovery approval.
    from urllib.parse import urlsplit
    segments = {part.lower() for part in urlsplit(url).path.split("/") if part}
    return segments.isdisjoint(_EXCLUDED_ACTION_SEGMENTS)


def _collect_links(page, cap: int) -> list[str]:
    try:
        # Hardcoded read-only DOM expression; never execute remote content as a script.
        links = page.locator("a[href]").evaluate_all(
            "(els) => els.slice(0, 100).map(el => el.href)"
        )
        return [str(x) for x in links if isinstance(x, str)][:cap]
    except Exception:
        return []


def run(plan: dict) -> dict:
    config = validate_plan(plan)
    ledger = new_ledger(config)
    try:
        from playwright.sync_api import sync_playwright  # optional runtime dependency
    except ImportError as e:
        raise RuntimeError("Playwright unavailable: install python package and Chromium") from e

    timeout_ms = int(plan.get("navigation_timeout_ms", 10000))
    if not 2000 <= timeout_ms <= 30000:
        raise ValueError("navigation_timeout_ms must be between 2000 and 30000")
    cap_links = int(plan.get("max_links_per_page", 20))
    if not 1 <= cap_links <= MAX_LINKS_PER_PAGE:
        raise ValueError("max_links_per_page outside bounds")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            for role in config["roles"]:
                if ledger.requests >= ledger.max_requests:
                    ledger.mark_session(role["id"], "blocked", "request_budget_exhausted")
                    continue
                # Fresh isolated session per declared test role; never import
                # another role's cookies or storage state.
                context = browser.new_context(accept_downloads=False,
                                              service_workers="block")
                try:
                    def scoped_route(route):
                        try:
                            if ledger.request(route.request.url):
                                route.continue_()
                            else:
                                route.abort()
                        except Exception:
                            route.abort()

                    context.route("**/*", scoped_route)
                    page = context.new_page()
                    page.set_default_timeout(timeout_ms)
                    if not _login(page, role, ledger, config["base"], timeout_ms):
                        continue

                    # Scope-approved, GET-only page navigations. No clicking
                    # destructive UI elements; no automatic form submissions.
                    pending = []
                    seen = set()
                    for path in [*config["protected_paths"], *config["seed_paths"]]:
                        url = ledger.discover(path, protected=path in config["protected_paths"])
                        if url is not None and url not in pending:
                            pending.append(url)

                    while pending and len(seen) < config["max_pages_per_role"]:
                        if ledger.requests >= ledger.max_requests:
                            ledger.mark_session(role["id"], "blocked", "request_budget_exhausted")
                            break
                        url = pending.pop(0)
                        if url in seen:
                            continue
                        seen.add(url)
                        try:
                            response = page.goto(url, wait_until="domcontentloaded",
                                                 timeout=timeout_ms)
                            current = _safe_route(ledger, config["base"], page.url)
                            status = response.status if response is not None else 0
                            # Redirects to login must not count as visits of an
                            # authenticated protected route.
                            if current != url or not 200 <= status < 400:
                                continue
                            if not _visible(page, role["authenticated_selector"], 800):
                                ledger.mark_session(role["id"], "expired",
                                                    "auth_marker_missing_after_navigation")
                                break
                            ledger.visit(role["id"], current, authenticated=True)
                            for href in _collect_links(page, cap_links):
                                normalized = ledger.discover(href, protected=True)
                                # Newly discovered links are inventory only unless
                                # the operator explicitly authorizes navigation.
                                approved = (plan.get("crawl_discovered_links") is True and
                                            plan.get("operator_approved_link_navigation") is True)
                                if (approved and normalized and _safe_discovered_navigation(normalized)
                                        and normalized not in seen and normalized not in pending):
                                    pending.append(normalized)
                        except Exception:
                            # A navigation error is a coverage gap, not a negative
                            # vulnerability result.
                            continue
                        time.sleep(config["min_delay_ms"] / 1000)
                finally:
                    context.close()
        finally:
            browser.close()
    return ledger.report()


def save_private_json(path: Path, document: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with os.fdopen(os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600),
                   "w", encoding="utf-8") as out:
        json.dump(document, out, indent=2, sort_keys=True)
        out.write("\n")
    os.replace(tmp, path)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--validate-only", action="store_true")
    args = parser.parse_args()
    if args.plan.stat().st_size > (1 << 20):
        parser.error("plan file too large")
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    if args.validate_only:
        options = validate_plan(plan)
        print(json.dumps({"valid": True, "roles": len(options["roles"]),
                          "request_budget": options["max_requests"]}))
        return
    try:
        report = run(plan)
    except RuntimeError as e:
        # Do not expose secrets or browser page contents in error output.
        parser.error(str(e))
    save_private_json(args.out, report)
    print(json.dumps({"coverage_complete": report["coverage_complete"],
                      "roles": len(report["sessions"]),
                      "gaps": len(report["gaps"]),
                      "requests": report["request_budget"]["used"]}))


if __name__ == "__main__":
    main()
