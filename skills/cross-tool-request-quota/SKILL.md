---
name: cross-tool-request-quota
description: Reconcile atomic shared SQLite HTTP request reservations from participating Go and Python tools, with fail-closed auditing of bypassable tool classes.
allowed-tools: Bash(python3:*)
---

# Shared request quota and enforcement audit

Operators may configure `ARTEX_NETWORK_QUOTA_DB` (an absolute path to a protected SQLite file) and `ARTEX_NETWORK_QUOTA_LIMIT` (1–10,000,000). Both values are required when enabled. The server forwards the exact task ID as `ARTEX_NETWORK_QUOTA_TASK_ID` to the managed Playwright child. The Go `networkquota` package and Python `shared_quota.py` use the same atomic table `request_quota(task_id, used)`. Attempts are charged before execution and exhausted or inaccessible budgets fail closed in participating paths.

**Scope:** ARTEX Go governed HTTP transports and WebFetch wrapper, plus managed Python Playwright route interception. WebFetch now reserves an additional unit after each approved HTTP redirect and disables direct proxy fallback while shared quotas are configured. Other unmediated browser, raw-socket, scanner and tool transports can still bypass this cooperative ledger. Native Playwright MCP, arbitrary Bash, scanners, raw sockets, direct connections and operating-system processes are **not** automatically mediated. Do not call this a universal enforced network quota until every network-capable tool is required to use the same proxy/gateway and unmediated outbound network is blocked. For Linux Docker, consider `egress-guard` in `enforce` mode, and verify its IPv6 and gateway limitations. Windows deployments require separate outbound firewall policy.

Use the `universal-quota-auditor` reviewer to keep `universal_network_quota_not_verified` open until direct egress is blocked and every participating tool is covered. Never increase limits by rotating task IDs or tools.
