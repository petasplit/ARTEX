"""Bounded, operator-approved multi-step test-account login flows.

Example: username -> Next -> password -> Sign in -> verified app marker.
No CAPTCHA solving, arbitrary JavaScript, secret literals or URL navigation.
"""
from __future__ import annotations

ACTIONS = {"fill_username", "fill_password", "fill_otp",
           "click", "wait_visible"}
MAX_STEPS = 10


def validate_login_flow(flow: object) -> list[dict]:
    if not isinstance(flow, list) or not 2 <= len(flow) <= MAX_STEPS:
        raise ValueError("login_flow_requires_2_to_10_steps")
    seen = set()
    for step in flow:
        if not isinstance(step, dict) or set(step) != {"action", "selector"}:
            raise ValueError("login_flow_invalid_step")
        action, selector = step["action"], step["selector"]
        if (action not in ACTIONS or not isinstance(selector, str) or
                not 1 <= len(selector) <= 200 or
                any(ord(c) < 32 for c in selector)):
            raise ValueError("login_flow_invalid_action_or_selector")
        seen.add(action)
    if not {"fill_username", "fill_password", "click"}.issubset(seen):
        raise ValueError("login_flow_requires_credentials_and_submit")
    return flow


def login_steps(page, role: dict, flow: list[dict], secret, otp_code,
                visible, timeout_ms: int) -> str:
    """Execute selectors on the already scope-constrained login page.

    Returns a fixed blocker label or empty string; never returns a password
    or exception text. The caller still has to verify its authenticated marker.
    """
    validate_login_flow(flow)
    email, password = secret(role, "username_env"), secret(role, "password_env")
    if not email or not password:
        return "test_credentials_missing"
    for step in flow:
        action = step["action"]
        selector = step["selector"]
        if action == "wait_visible":
            if not visible(page, selector, timeout_ms):
                return "login_step_not_visible"
            continue
        if action == "fill_otp":
            code = otp_code(role)
            if not code:
                return "otp_requires_operator"
            page.locator(selector).first.fill(code, timeout=timeout_ms)
        elif action == "fill_username":
            page.locator(selector).first.fill(email, timeout=timeout_ms)
        elif action == "fill_password":
            page.locator(selector).first.fill(password, timeout=timeout_ms)
        else:
            page.locator(selector).first.click(timeout=timeout_ms)
    return ""
