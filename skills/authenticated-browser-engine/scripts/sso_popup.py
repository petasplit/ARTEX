"""Constrained popup SSO interaction for explicitly authorized test IdPs.

It does not click consent, bypass challenges, or accept unapproved IdP origins.
It only fills the operator-declared test login selectors.
"""
from __future__ import annotations

from model import canonical


def popup_sso_login(page, role: dict, ledger, base: str, timeout_ms: int,
                    secret, otp_code, visible) -> bool:
    sso = role["sso"]
    role_id = role["id"]
    origin_set = {x.rstrip("/").lower() for x in sso["allowed_idp_origins"]}
    # Declared IdP only, never a wildcard, origin suffix, or arbitrary redirect.
    if not origin_set.issubset(ledger.idp_origins):
        ledger.mark_session(role_id, "blocked", "sso_idp_scope_unapproved")
        return False
    username = secret(sso, "username_env")
    password = secret(sso, "password_env")
    if not username or not password:
        ledger.mark_session(role_id, "blocked", "sso_test_credentials_missing")
        return False
    try:
        login_url = canonical(role["login_url"], base, ledger.origins)
        if not login_url:
            ledger.mark_session(role_id, "blocked", "sso_login_url_out_of_scope")
            return False
        page.goto(login_url, wait_until="domcontentloaded", timeout=timeout_ms)
        if visible(page, role.get("captcha_selector", ""), 500):
            ledger.mark_session(role_id, "blocked", "captcha_requires_operator")
            return False
        with page.expect_popup(timeout=timeout_ms) as popup_info:
            page.locator(sso["trigger_selector"]).first.click(timeout=timeout_ms)
        popup = popup_info.value
        popup.wait_for_load_state("domcontentloaded", timeout=timeout_ms)
        if canonical(popup.url, base, origin_set) is None:
            ledger.mark_session(role_id, "blocked", "sso_popup_origin_unapproved")
            popup.close()
            return False
        if visible(popup, sso.get("captcha_selector", ""), 500):
            ledger.mark_session(role_id, "blocked", "sso_captcha_requires_operator")
            return False
        popup.locator(sso["username_selector"]).first.fill(username, timeout=timeout_ms)
        popup.locator(sso["password_selector"]).first.fill(password, timeout=timeout_ms)
        popup.locator(sso["submit_selector"]).first.click(timeout=timeout_ms)
        if sso.get("otp_selector") and not popup.is_closed():
            if visible(popup, sso["otp_selector"], 1500):
                code = otp_code(sso)
                if not code:
                    ledger.mark_session(role_id, "blocked", "sso_otp_requires_operator")
                    return False
                popup.locator(sso["otp_selector"]).first.fill(code, timeout=timeout_ms)
                if sso.get("otp_submit_selector"):
                    popup.locator(sso["otp_submit_selector"]).first.click(timeout=timeout_ms)
        # Session success is established ONLY in the relying-party app.
        if not visible(page, role["authenticated_selector"], timeout_ms):
            ledger.mark_session(role_id, "blocked", "sso_callback_unverified")
            return False
        ledger.mark_session(role_id, "authenticated")
        return True
    except Exception:
        # Exceptions can include selectors and input; never echo their text.
        ledger.mark_session(role_id, "blocked", "sso_popup_or_callback_failed")
        return False
