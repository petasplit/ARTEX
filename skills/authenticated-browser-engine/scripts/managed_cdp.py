"""ARTEX-managed Chrome DevTools connection admission.

The ARTEX backend issues a short-lived CDP token through its loopback proxy,
holds the browser lease and revokes the token after the tool call. This module
never discovers or connects to an arbitrary Chrome debugging endpoint.
"""
from __future__ import annotations

import os
import re
from urllib.parse import urlsplit

PROXY_ENDPOINT = re.compile(
    r"^/cdp/[0-9a-f]{64}/devtools/browser$",
    re.ASCII,
)


def managed_cdp_endpoint(environment: dict | None = None) -> str:
    env = os.environ if environment is None else environment
    raw = env.get("ARTEX_BROWSER_MANAGED_CDP_ENDPOINT", "")
    if not isinstance(raw, str) or len(raw) > 300 or not raw:
        raise ValueError("managed_browser_endpoint_missing_or_invalid")
    try:
        url = urlsplit(raw)
        if (url.scheme != "ws" or url.hostname != "127.0.0.1" or
                url.username is not None or url.password is not None or
                url.query or url.fragment or not url.port or
                not PROXY_ENDPOINT.fullmatch(url.path) or
                url.netloc != f"127.0.0.1:{url.port}"):
            raise ValueError("managed_browser_endpoint_outside_artex_proxy")
    except ValueError as exc:
        raise ValueError("managed_browser_endpoint_outside_artex_proxy") from exc
    return raw


def connect_managed(playwright, environment: dict | None = None):
    endpoint = managed_cdp_endpoint(environment)
    return playwright.chromium.connect_over_cdp(endpoint, timeout=10000)
