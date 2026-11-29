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
import tempfile
import time

from model import MAX_LINKS_PER_PAGE, canonical, new_ledger, validate_plan
from session_vault import SessionVaultError, store, restore, discard
from sso_popup import popup_sso_login
from progress import ProgressRecorder
from managed_cdp import connect_managed, managed_cdp_endpoint
from checkpoint import plan_digest, incomplete_inventory
from plan_integrity import APPROVED_PLAN_ENV, verify_approved_plan
from auth_flow import login_steps
from shared_quota import SharedQuota
from websocket_policy import route_websocket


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


def _wait_for_otp(role: dict, timeout_ms: int) -> str:
    """Wait briefly for an authorized inbox adapter to publish the code."""
    code = _otp_code(role)
    if code or not _secret(role, "otp_file_env"):
        return code
    deadline = time.monotonic() + min(timeout_ms / 1000, 45)
    while time.monotonic() < deadline:
        time.sleep(1)
        code = _otp_code(role)
        if code:
            return code
    return ""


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
    if isinstance(role.get("sso"), dict):
        return popup_sso_login(page, role, ledger, base, timeout_ms,
                               _secret, lambda r: _wait_for_otp(r, timeout_ms), _visible)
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
        if role.get("login_flow"):
            blocker = login_steps(page, role, role["login_flow"], _secret,
                                  lambda r: _wait_for_otp(r, timeout_ms), _visible, timeout_ms)
            if blocker:
                ledger.mark_session(name, "blocked", blocker)
                return False
        else:
            page.locator(role["username_selector"]).first.fill(email, timeout=timeout_ms)
            page.locator(role["password_selector"]).first.fill(password, timeout=timeout_ms)
            page.locator(role["submit_selector"]).first.click(timeout=timeout_ms)
            otp_selector = role.get("otp_selector", "")
            if otp_selector and _visible(page, otp_selector, 1800):
                code = _wait_for_otp(role, timeout_ms)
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


def _fresh_context(browser, ledger, timeout_ms: int, state=None, *, role: str = "", websocket_config=None):
    opts = {"accept_downloads": False, "service_workers": "block"}
    if state is not None:
        opts["storage_state"] = state
    context = browser.new_context(**opts)

    def scoped_route(route):
        try:
            if ledger.request(route.request.url):
                route.continue_()
            else:
                route.abort()
        except Exception:
            route.abort()

    context.route("**/*", scoped_route)
    # HTTP interception does not cover WebSockets. Register the independent
    # WebSocket gate BEFORE creating a page to avoid an unmetered handshake.
    # Unsupported Playwright versions must fail closed.
    if not hasattr(context, "route_web_socket"):
        context.close()
        raise RuntimeError("websocket_interception_required")
    context.route_web_socket("**/*", lambda ws: route_websocket(
        ws, ledger, websocket_config or {"websocket_policy": "block"}))
    if role:
        # Observe only XHR/fetch calls made after the role's authenticated
        # marker has been verified. The ledger excludes IdPs and off-origin
        # requests and records no headers, query strings or request bodies.
        context.on("request", lambda request: ledger.observe_api(
            role, request.url, request.method, request.resource_type))
    page = context.new_page()
    page.set_default_timeout(timeout_ms)
    return context, page


def _try_restore_session(page, role: dict, ledger, config: dict,
                         timeout_ms: int) -> bool:
    candidates = [*config["protected_paths"], *config["seed_paths"]]
    probe = candidates[0] if candidates else config["base"]
    url = canonical(probe, config["base"], config["origins"])
    if url is None:
        return False
    try:
        response = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
        final = canonical(page.url, config["base"], config["origins"])
        if (final != url or response is None or not 200 <= response.status < 400 or
                not _visible(page, role["authenticated_selector"], timeout_ms)):
            return False
        ledger.mark_session(role["id"], "authenticated")
        ledger.sessions[role["id"]]["restored"] = True
        return True
    except Exception:
        return False


def run(plan: dict, progress: ProgressRecorder | None = None, *, managed: bool = False,
        checkpoint_path: Path | None = None) -> dict:
    config = validate_plan(plan)
    ledger = new_ledger(config)
    try:
        quota = SharedQuota.from_env()
    except ValueError:
        raise RuntimeError("shared_network_quota_configuration_invalid") from None
    if quota is not None:
        ledger.reserve_shared_request = quota.reserve
    digest = plan_digest(config, plan)
    previous_routes = []
    if checkpoint_path is not None:
        previous_routes, used_requests = incomplete_inventory(checkpoint_path, config, digest)
        # Resume only the scope-checked route inventory and cumulative budget.
        # Previously visited/authenticated states are NEVER imported.
        ledger.requests = used_requests
        for url, protected in previous_routes:
            ledger.discover(url, protected=protected)

    def emit(role: str, stage: str, blocker: str = "") -> None:
        if progress is not None:
            progress.record(
                role, stage, requests=ledger.requests, discovered=len(ledger.routes),
                visited=sum(
                    bool(item["visited"]) if role == "system"
                    else role in item["role_visits"]
                    for item in ledger.routes.values()),
                blocker=blocker)
        # Checkpoint persistence is independent of the optional live progress
        # recorder: an interrupted Python API caller must still keep evidence.
        if checkpoint_path is not None:
            snap = ledger.report()
            snap["scope_digest"] = digest
            snap["run_status"] = ("finished" if stage == "run_finished" else
                                  "interrupted" if stage == "run_interrupted" else
                                  "running")
            if stage != "run_finished":
                snap["coverage_complete"] = False
            save_private_json(checkpoint_path, snap)
    emit("system", "run_started")
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        raise RuntimeError("Playwright unavailable: install python package and Chromium") from e

    timeout_ms = int(plan.get("navigation_timeout_ms", 10000))
    if not 2000 <= timeout_ms <= 30000:
        raise ValueError("navigation_timeout_ms must be between 2000 and 30000")
    cap_links = int(plan.get("max_links_per_page", 20))
    if not 1 <= cap_links <= MAX_LINKS_PER_PAGE:
        raise ValueError("max_links_per_page outside bounds")

    vault_config = config["session_vault"]
    use_vault = vault_config.get("enabled") is True
    vault_dir = Path(vault_config["directory"]) if use_vault else None

    try:
        with sync_playwright() as playwright:
            # A managed run can only attach through the ARTEX server-issued
            # loopback CDP proxy. It never launches a competing Chromium.
            browser = connect_managed(playwright) if managed else playwright.chromium.launch(headless=True)
            try:
                for role in config["roles"]:
                    name = role["id"]
                    emit(name, "role_started")
                    if ledger.requests >= ledger.max_requests:
                        ledger.mark_session(name, "blocked", "request_budget_exhausted")
                        emit(name, "role_blocked", "request_budget_exhausted")
                        continue
                    snapshot = None
                    if use_vault:
                        try:
                            snapshot = restore(vault_dir, config["base"],
                                               config["origins"], name)
                        except SessionVaultError:
                            # No silent downgrade to plaintext or cached credentials.
                            ledger.mark_session(name, "blocked", "session_vault_unavailable")
                            emit(name, "role_blocked", "session_vault_unavailable")
                            continue

                    context, page = _fresh_context(browser, ledger, timeout_ms, snapshot, role=name, websocket_config=config)
                    try:
                        resumed = False
                        if snapshot is not None:
                            resumed = _try_restore_session(page, role, ledger, config,
                                                           timeout_ms)
                            if resumed:
                                emit(name, "session_restored")
                            if not resumed:
                                # Never reuse a failed restoration context for login.
                                if use_vault:
                                    discard(vault_dir, name)
                                context.close()
                                context, page = _fresh_context(browser, ledger, timeout_ms, role=name, websocket_config=config)

                        if not resumed and not _login(page, role, ledger,
                                                      config["base"], timeout_ms):
                            emit(name, "role_blocked",
                                 ledger.sessions.get(name, {}).get("blocker", "login_unverified"))
                            continue
                        if not resumed:
                            emit(name, "login_verified")

                        if use_vault and not resumed:
                            try:
                                store(vault_dir, config["base"], config["origins"],
                                      name, context.storage_state(),
                                      ttl_seconds=vault_config.get("ttl_seconds", 3600))
                            except SessionVaultError:
                                ledger.mark_session(name, "blocked",
                                                    "session_vault_write_failed")
                                emit(name, "role_blocked", "session_vault_write_failed")
                                continue

                        pending = []
                        seen = set()
                        for path in [*config["protected_paths"], *config["seed_paths"]]:
                            url = ledger.discover(path, protected=path in config["protected_paths"])
                            if url is not None and url not in pending:
                                pending.append(url)
                        if (plan.get("crawl_discovered_links") is True and
                                plan.get("operator_approved_link_navigation") is True):
                            # Previously discovered inventory is queued only
                            # under explicit navigation approval. No old role
                            # visit evidence is imported into this browser run.
                            for old_url, _ in previous_routes:
                                if (_safe_discovered_navigation(old_url) and
                                        old_url not in pending):
                                    pending.append(old_url)

                        while pending and len(seen) < config["max_pages_per_role"]:
                            if ledger.requests >= ledger.max_requests:
                                ledger.mark_session(name, "blocked",
                                                    "request_budget_exhausted")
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
                                if current != url or not 200 <= status < 400:
                                    continue
                                if not _visible(page, role["authenticated_selector"], 800):
                                    ledger.mark_session(name, "expired",
                                                        "auth_marker_missing_after_navigation")
                                    if use_vault:
                                        discard(vault_dir, name)
                                    break
                                ledger.visit(name, current, authenticated=True)
                                for href in _collect_links(page, cap_links):
                                    normalized = ledger.discover(href, protected=True)
                                    approved = (plan.get("crawl_discovered_links") is True and
                                                plan.get("operator_approved_link_navigation") is True)
                                    if (approved and normalized and _safe_discovered_navigation(normalized)
                                            and normalized not in seen and normalized not in pending):
                                        pending.append(normalized)
                                # Commit both verified visit and newly discovered
                                # route inventory before the next navigation.
                                emit(name, "route_visited")
                            except Exception as exc:
                                # When the server revokes the CDP lease (for
                                # example during an operator takeover), stop
                                # instead of claiming a clean completed pass.
                                label = type(exc).__name__.lower()
                                if ("targetclosed" in label or
                                        "connectionclosed" in label or
                                        "browserclosed" in label):
                                    ledger.mark_session(name, "blocked",
                                                        "browser_connection_interrupted")
                                    emit(name, "role_blocked", "browser_connection_interrupted")
                                    break
                                continue
                            time.sleep(config["min_delay_ms"] / 1000)
                    finally:
                        emit(name, "role_completed",
                             ledger.sessions.get(name, {}).get("blocker", ""))
                        context.close()
            finally:
                # In managed mode ARTEX owns the Chromium process; leaving the
                # Playwright transport must not shut down the operator's browser.
                if not managed:
                    browser.close()
    except Exception:
        # This is an incomplete assessment, not an absence-of-vulnerability
        # result. Do not reflect exception text: it can contain token URLs.
        emit("system", "run_interrupted")
        raise RuntimeError("browser_run_interrupted") from None
    emit("system", "run_finished")
    report = ledger.report()
    report["scope_digest"] = digest
    report["run_status"] = "finished"
    return report

def save_private_json(path: Path, document: dict) -> None:
    # Checkpoint files can contain route inventories, but never raw cookies or
    # login secrets. Do not follow an attacker-placed output symlink or a
    # predictable .tmp file left over from an interrupted earlier run.
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError("browser_checkpoint_path_is_symlink")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp_name = tempfile.mkstemp(
        prefix="." + path.name + ".", suffix=".tmp", dir=str(path.parent))
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(document, out, indent=2, sort_keys=True)
            out.write("\n")
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--validate-only", action="store_true")
    parser.add_argument("--managed", action="store_true", help="attach using server-issued ARTEX CDP proxy")
    args = parser.parse_args()
    if args.plan.is_symlink() or args.plan.stat().st_size > (1 << 20):
        parser.error("plan file is symlinked or too large")
    raw_plan = args.plan.read_bytes()
    # Verify the exact bytes we parse, not a previous server-side read.
    # Standalone runners remain supported without a managed approval.
    try:
        verify_approved_plan(raw_plan,
                             required=args.managed or APPROVED_PLAN_ENV in os.environ)
    except ValueError:
        parser.error("browser plan no longer matches operator approval")
    plan = json.loads(raw_plan.decode("utf-8"))
    if args.validate_only:
        options = validate_plan(plan)
        if args.managed:
            managed_cdp_endpoint()
        print(json.dumps({"valid": True, "roles": len(options["roles"]),
                          "request_budget": options["max_requests"], "managed": args.managed}))
        return
    try:
        report = run(plan, ProgressRecorder(args.out.with_name("browser-progress.json")),
                     managed=args.managed, checkpoint_path=args.out)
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
