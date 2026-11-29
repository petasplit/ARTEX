"""Pure scope, route-ledger and assessment functions for authenticated Playwright runs.

This module never opens a network connection or reads credentials.
"""
from __future__ import annotations
import json
import time
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit, urlunsplit
from auth_flow import validate_login_flow
from otp_inbox import validate_otp_settings

MAX_ROLES = 6
MAX_PAGES_PER_ROLE = 80
MAX_REQUESTS = 1000
MAX_LINKS_PER_PAGE = 40


def canonical(raw: str, base: str, origins: set[str]) -> str | None:
    """Fail closed: exact scheme+host+port matching; never persist query secrets."""
    if not isinstance(raw, str) or len(raw) > 4096:
        return None
    try:
        joined = urlsplit(urljoin(base, raw))
        if joined.scheme not in ("http", "https") or not joined.hostname:
            return None
        if joined.username is not None or joined.password is not None:
            return None
        host = joined.hostname.lower().rstrip(".")
        # urlsplit.port raises on malformed port.
        port = joined.port
        scheme = joined.scheme.lower()
        authority = host
        if ":" in host and not host.startswith("["):
            authority = f"[{host}]"
        if port is not None:
            authority = f"{authority}:{port}"
        origin = f"{scheme}://{authority}"
        if origin not in origins:
            return None
        path = joined.path or "/"
        if not path.startswith("/"):
            return None
        return urlunsplit((scheme, authority, path, "", ""))
    except (ValueError, UnicodeError):
        return None


def validate_plan(plan: dict) -> dict:
    if not isinstance(plan, dict):
        raise ValueError("plan must be a JSON object")
    origins = plan.get("allowed_origins")
    if not isinstance(origins, list) or not origins or len(origins) > 16:
        raise ValueError("1-16 exact allowed_origins required")
    verified = set()
    for origin in origins:
        if not isinstance(origin, str):
            raise ValueError("origin must be a string")
        try:
            u = urlsplit(origin)
            if (u.scheme not in ("http", "https") or not u.hostname or
                "*" in u.hostname or u.path not in ("", "/") or
                u.query or u.fragment or u.username):
                raise ValueError("invalid origin")
            normalized = canonical("/", origin, {origin.rstrip("/")})
            if normalized is None:
                raise ValueError("invalid origin")
            verified.add(origin.rstrip("/").lower())
        except ValueError as e:
            raise ValueError("invalid allowed origin") from e
    base = plan.get("base_url")
    if not isinstance(base, str) or canonical(base, base, verified) is None:
        raise ValueError("base_url must be inside exact allowed_origins")
    roles = plan.get("roles")
    if not isinstance(roles, list) or not 1 <= len(roles) <= MAX_ROLES:
        raise ValueError("1-6 test roles required")
    names = set()
    for role in roles:
        if not isinstance(role, dict) or not isinstance(role.get("id"), str):
            raise ValueError("each role needs id")
        ident = role["id"]
        if not ident or len(ident) > 40 or not all(c.isalnum() or c in "_-" for c in ident):
            raise ValueError("invalid role id")
        if ident in names:
            raise ValueError("duplicate role id")
        names.add(ident)
        for key in ("login_url", "authenticated_selector"):
            if not isinstance(role.get(key), str) or not role[key]:
                raise ValueError(f"role {ident} missing {key}")
        if canonical(role["login_url"], base, verified) is None:
            raise ValueError("login URL out of scope")
        validate_otp_settings(role)
        sso = role.get("sso")
        if sso is not None:
            if not isinstance(sso, dict) or sso.get("operator_approved") is not True:
                raise ValueError("SSO popup flow requires explicit operator approval")
            validate_otp_settings(sso)
            for key in ("trigger_selector", "username_selector", "password_selector",
                        "submit_selector", "username_env", "password_env"):
                if not isinstance(sso.get(key), str) or not sso[key]:
                    raise ValueError(f"role {ident} SSO missing {key}")
            idp_list = sso.get("allowed_idp_origins")
            if not isinstance(idp_list, list) or not 1 <= len(idp_list) <= 4:
                raise ValueError("SSO needs 1-4 explicit IdP origins")
            for value in idp_list:
                if not isinstance(value, str):
                    raise ValueError("IdP origin must be a string")
                u = urlsplit(value)
                if (u.scheme not in ("https", "http") or not u.hostname or
                    "*" in u.hostname or u.path not in ("", "/") or
                    u.query or u.fragment or
                    u.username is not None or u.password is not None):
                    raise ValueError("invalid IdP origin")
                if canonical("/", value, {value.rstrip("/").lower()}) is None:
                    raise ValueError("invalid IdP origin")
            for secret in ("username_env", "password_env", "otp_env", "otp_file_env"):
                if secret in sso and not str(sso[secret]).startswith("ARTEX_TEST_"):
                    raise ValueError("SSO test credentials must use ARTEX_TEST_*")
        else:
            for key in ("username_selector", "password_selector", "submit_selector",
                        "username_env", "password_env"):
                if not isinstance(role.get(key), str) or not role[key]:
                    raise ValueError(f"role {ident} missing {key}")
        for secret in ("username_env", "password_env", "otp_env", "otp_file_env"):
            if secret in role and not str(role[secret]).startswith("ARTEX_TEST_"):
                raise ValueError("test credentials must be named via ARTEX_TEST_* environment variables")
        if "login_flow" in role:
            if sso is not None:
                raise ValueError("login_flow cannot be combined with popup SSO")
            if role.get("operator_approved_login_flow") is not True:
                raise ValueError("multi-step login requires operator approval")
            validate_login_flow(role["login_flow"])
    page_limit = plan.get("max_pages_per_role", 20)
    requests = plan.get("max_requests", 200)
    delay = plan.get("min_delay_ms", 250)
    recovery_limit = plan.get("max_reauth_per_role", 1)
    timeout_ms = plan.get("navigation_timeout_ms", 10000)
    cap_links = plan.get("max_links_per_page", 20)
    if type(timeout_ms) is not int or not 2000 <= timeout_ms <= 30000:
        raise ValueError("navigation_timeout_ms must be between 2000 and 30000")
    if type(cap_links) is not int or not 1 <= cap_links <= MAX_LINKS_PER_PAGE:
        raise ValueError("max_links_per_page outside bounds")
    if type(recovery_limit) is not int or not 0 <= recovery_limit <= 2:
        raise ValueError("max_reauth_per_role must be 0-2")
    if type(page_limit) is not int or not 1 <= page_limit <= MAX_PAGES_PER_ROLE:
        raise ValueError("max_pages_per_role outside bounds")
    if type(requests) is not int or not 1 <= requests <= MAX_REQUESTS:
        raise ValueError("max_requests outside bounds")
    if type(delay) is not int or not 100 <= delay <= 10000:
        raise ValueError("min_delay_ms outside bounds")
    seed_paths = plan.get("seed_paths", [])
    protected_paths = plan.get("protected_paths", [])
    if not isinstance(seed_paths, list) or not isinstance(protected_paths, list):
        raise ValueError("paths must be arrays")
    if len(seed_paths) > 80 or len(protected_paths) > 80:
        raise ValueError("too many paths")
    for path in [*seed_paths, *protected_paths]:
        if not isinstance(path, str) or canonical(path, base, verified) is None:
            raise ValueError("out-of-scope route")
    idp_origins = set()
    for role in roles:
        sso = role.get("sso")
        if isinstance(sso, dict):
            idp_origins.update(v.rstrip("/").lower() for v in sso["allowed_idp_origins"])
    vault = plan.get("session_vault", {})
    if not isinstance(vault, dict):
        raise ValueError("session_vault must be a configuration object")
    if vault.get("enabled"):
        if vault.get("operator_approved") is not True:
            raise ValueError("session restoration requires operator approval")
        directory = vault.get("directory")
        if not isinstance(directory, str) or not directory.strip() or len(directory) > 1024:
            raise ValueError("vault directory required")
        if vault.get("ttl_seconds", 3600) not in range(60, 86401):
            raise ValueError("session vault ttl must be 60-86400 seconds")
    socket_policy = plan.get("websocket_policy", "block")
    if socket_policy not in ("block", "bounded"):
        raise ValueError("invalid_websocket_policy")
    socket_frames = plan.get("max_websocket_frames", 100)
    socket_bytes = plan.get("max_websocket_message_bytes", 16384)
    if (type(socket_frames) is not int or not 1 <= socket_frames <= 1000 or
            type(socket_bytes) is not int or not 64 <= socket_bytes <= 65536):
        raise ValueError("invalid_websocket_frame_limits")
    if socket_policy == "bounded" and plan.get("operator_approved_websocket") is not True:
        raise ValueError("bounded_websocket_requires_operator_approval")
    return {"base": canonical(base, base, verified), "origins": verified,
            "idp_origins": idp_origins, "session_vault": vault,
            "roles": roles, "seed_paths": seed_paths, "protected_paths": protected_paths,
            "max_pages_per_role": page_limit, "max_requests": requests,
            "min_delay_ms": delay, "max_reauth_per_role": recovery_limit,
            "navigation_timeout_ms": timeout_ms, "max_links_per_page": cap_links,
            "websocket_policy": socket_policy,
            "max_websocket_frames": socket_frames,
            "max_websocket_message_bytes": socket_bytes}


@dataclass
class RouteLedger:
    base: str
    origins: set[str]
    expected_roles: list[str]
    idp_origins: set[str] = field(default_factory=set)
    declared_protected: set[str] = field(default_factory=set)
    routes: dict = field(default_factory=dict)
    api_endpoints: dict = field(default_factory=dict)
    sessions: dict = field(default_factory=dict)
    session_recovery: dict = field(default_factory=dict)
    navigation_failures: dict = field(default_factory=dict)
    requests: int = 0
    denied_requests: int = 0
    max_requests: int = 200
    reserve_shared_request: object = None

    def discover(self, url: str, *, protected: bool = False) -> str | None:
        url = canonical(url, self.base, self.origins)
        if url is None:
            return None
        item = self.routes.setdefault(url, {
            "url": url, "discovered": True, "visited": False,
            "visited_authenticated": False, "requires_auth": False,
            "role_visits": {}, "network_observed": False,
        })
        if protected or url in self.declared_protected:
            item["requires_auth"] = True
        return url

    def request(self, url: str) -> bool:
        allowed = canonical(url, self.base, self.origins | self.idp_origins) is not None
        if not allowed or self.requests >= self.max_requests:
            self.denied_requests += 1
            return False
        # This request is about to be forwarded. Require an atomic reservation
        # from the same task-level ledger that ARTEX's Go HTTP paths use.
        if self.reserve_shared_request is not None:
            try:
                if not self.reserve_shared_request():
                    self.denied_requests += 1
                    return False
            except Exception:
                self.denied_requests += 1
                return False
        self.requests += 1
        return True

    def observe_api(self, role: str, url: str, method: str,
                    resource_type: str) -> None:
        """Passively inventory authenticated XHR/fetch calls. Never replay.

        No request bodies, query strings, headers, tokens or response bodies
        are saved. A network observation is not a security test or a verified
        ability to invoke the same endpoint under a different role.
        """
        if (role not in self.expected_roles or
                self.sessions.get(role, {}).get("state") != "authenticated" or
                resource_type not in ("fetch", "xhr") or
                method not in ("GET", "POST", "PUT", "PATCH", "DELETE",
                               "HEAD", "OPTIONS")):
            return
        safe = canonical(url, self.base, self.origins)
        if safe is None or len(safe) > 1024:
            return
        key = (method, safe)
        if key not in self.api_endpoints:
            if len(self.api_endpoints) >= 160:
                return
            self.api_endpoints[key] = {
                "method": method, "url": safe, "roles_observed": [],
                "observations": 0, "passive_only": True,
            }
        item = self.api_endpoints[key]
        item["observations"] = min(item["observations"] + 1, 10000)
        if role not in item["roles_observed"]:
            item["roles_observed"].append(role)
            item["roles_observed"].sort()

    def mark_session(self, role: str, state: str, blocker: str = "") -> None:
        if role not in self.expected_roles:
            raise ValueError("undeclared role")
        if state not in ("authenticated", "blocked", "expired", "unknown"):
            raise ValueError("invalid session state")
        self.sessions[role] = {"role": role, "state": state, "blocker": blocker[:120]}

    def invalidate_session(self, role: str, blocker: str) -> None:
        """Drop this role's visit credit before any attempt to renew its session."""
        self.mark_session(role, "expired", blocker)
        for row in self.routes.values():
            row["role_visits"].pop(role, None)
            row["visited"] = bool(row["role_visits"])
            row["visited_authenticated"] = any(v.get("authenticated") for v in row["role_visits"].values())

    def navigation_failure(self, role: str, url: str, reason: str) -> None:
        if role not in self.expected_roles or reason not in {
            "http_status_rejected", "navigation_redirected", "navigation_failed",
            "browser_connection_interrupted", "auth_marker_missing_after_navigation"
        }:
            raise ValueError("invalid navigation failure")
        clean = canonical(url, self.base, self.origins)
        if clean is None:
            return
        key = (role, clean)
        if key not in self.navigation_failures and len(self.navigation_failures) >= 480:
            return
        self.navigation_failures[key] = {"role": role, "route": clean, "reason": reason}

    def visit(self, role: str, url: str, *, authenticated: bool) -> None:
        if role not in self.expected_roles:
            raise ValueError("undeclared role")
        clean = self.discover(url)
        if clean is None:
            return
        # Only observed page navigation is a visit, not a HAR/network request.
        row = self.routes[clean]
        self.navigation_failures.pop((role, clean), None)
        row["visited"] = True
        row["role_visits"][role] = {"authenticated": bool(authenticated)}
        if authenticated and self.sessions.get(role, {}).get("state") == "authenticated":
            row["visited_authenticated"] = True

    def report(self) -> dict:
        all_roles = self.expected_roles
        gaps = []
        for role in all_roles:
            state = self.sessions.get(role, {}).get("state", "unknown")
            if state != "authenticated":
                gaps.append({"kind": "login_unverified", "role": role})
            for url, item in self.routes.items():
                visit = item["role_visits"].get(role, {})
                if not visit:
                    gaps.append({"kind": "discovered_route_unvisited", "role": role, "route": url})
                elif item["requires_auth"] and not visit.get("authenticated"):
                    gaps.append({"kind": "protected_route_unvisited", "role": role, "route": url})
        return {
            "schema": 1, "runner": "artex-playwright-python-v1",
            "generated_at_unix": int(time.time()),
            "allowed_hosts": sorted({urlsplit(o).hostname for o in self.origins}),
            "roles_expected": list(all_roles),
            "sessions": [self.sessions.get(role, {"role": role, "state": "unknown", "blocker": ""})
                         for role in all_roles],
            "routes": sorted(self.routes.values(), key=lambda x: x["url"]),
            "session_recovery": {role: dict(item) for role, item in sorted(self.session_recovery.items())},
            "navigation_failures": sorted(self.navigation_failures.values(), key=lambda row: (row["role"], row["route"])),
            "api_endpoints": sorted(self.api_endpoints.values(),
                                    key=lambda x: (x["url"], x["method"])),
            "request_budget": {"used": self.requests, "max": self.max_requests,
                               "denied": self.denied_requests},
            "gaps": gaps[:240],
            "coverage_complete": bool(all_roles and any(x["requires_auth"] for x in self.routes.values()) and not gaps),
            "secure_verdict": None,
            "findings": [], "artifacts": [], "baseline": [], "negative_controls": [],
            "note": "Authenticated navigation and passive API observations are not security-test results.",
        }


def new_ledger(settings: dict) -> RouteLedger:
    ledger = RouteLedger(base=settings["base"], origins=settings["origins"],
                         idp_origins=settings.get("idp_origins", set()),
                         expected_roles=[r["id"] for r in settings["roles"]],
                         max_requests=settings["max_requests"])
    for url in settings["protected_paths"]:
        clean = canonical(url, ledger.base, ledger.origins)
        if clean:
            ledger.declared_protected.add(clean)
            ledger.discover(clean, protected=True)
    for url in settings["seed_paths"]:
        ledger.discover(url)
    return ledger
