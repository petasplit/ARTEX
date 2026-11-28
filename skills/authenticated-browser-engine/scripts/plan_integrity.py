"""Exact-byte managed browser plan approval.

An agent-writable browser-plan.json may name an authorized *origin* while
silently changing signup selectors, account roles or request limits. The ARTEX
server separately pins the SHA-256 of the entire approved plan and conveys
it only to the scoped child. Check again after Python reads the file to
reject changes between the server's read and this process's read.

The digest is not a secret or signature; it enforces operator-controlled
configuration only when the server's environment is protected from workers.
"""
from __future__ import annotations

import hashlib
import hmac
import os

APPROVED_PLAN_ENV = "ARTEX_BROWSER_APPROVED_PLAN_SHA256"
MAX_PLAN_BYTES = 1 << 20


def verify_approved_plan(raw: bytes, environment: dict | None = None,
                         *, required: bool = False) -> None:
    if not isinstance(raw, bytes) or not 2 <= len(raw) <= MAX_PLAN_BYTES:
        raise ValueError("managed_browser_plan_invalid_bytes")
    env = os.environ if environment is None else environment
    expected = env.get(APPROVED_PLAN_ENV, "")
    if not required and not expected:
        return
    if (not isinstance(expected, str) or len(expected) != 64 or
            not all(c in "0123456789abcdef" for c in expected)):
        raise ValueError("managed_browser_plan_approval_missing_or_invalid")
    actual = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise ValueError("managed_browser_plan_changed_after_operator_approval")
