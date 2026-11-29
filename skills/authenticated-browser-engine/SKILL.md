---
name: authenticated-browser-engine
description: Bounded role-aware Playwright crawling of explicitly authorized test accounts with exact-origin scope checks, OTP handoff, and per-route authenticated coverage.
allowed-tools: Bash(python3:*)
---

# Authenticated Browser Engine (experimental)

Runs normal sign-in for explicitly configured **test accounts**, then explores configured protected routes and same-origin links in isolated browser sessions. It does not solve or bypass CAPTCHA, MFA, passkeys, or SSO challenges. It records those as blockers.

**Requirements (installed separately):**

\`\`\`bash
python -m pip install playwright cryptography
python -m playwright install chromium
\`\`\`

Only use systems for which you have testing authorization and sufficient request budgets. Never point the runner at a production site without scope approval; the runtime aborts off-origin requests, including third-party CDNs, and can therefore break some legitimate login pages.

Example plan (no secret values in JSON):

\`\`\`json
{
  "base_url": "https://app.example.test",
  "allowed_origins": ["https://app.example.test"],
  "roles": [{
    "id": "member",
    "login_url": "/login",
    "username_selector": "#email",
    "password_selector": "#password",
    "submit_selector": "#submit",
    "authenticated_selector": "#user-menu",
    "username_env": "ARTEX_TEST_MEMBER_EMAIL",
    "password_env": "ARTEX_TEST_MEMBER_PASSWORD",
    "otp_selector": "input[autocomplete=one-time-code]",
    "otp_env": "ARTEX_TEST_MEMBER_OTP"
  }],
  "seed_paths": ["/dashboard"],
  "protected_paths": ["/dashboard", "/settings"],
  "max_pages_per_role": 20,
  "max_requests": 200,
  "min_delay_ms": 250
}
\`\`\`

Set the required \`ARTEX_TEST_*\` variables in your own process environment. For a code retrieved through an operator-controlled inbox adapter, set a role's \`otp_file_env\` to another \`ARTEX_TEST_*\` variable containing a private file path. Account creation is disabled by default; it can be enabled only by an explicit \`signup\` entry with \`operator_approved: true\`, using the same operator-supplied test credentials.

Run:

\`\`\`bash
python skills/authenticated-browser-engine/scripts/crawl.py \
  --plan browser-plan.json \
  --out data/tasks/1/i10/assessment-input.json
\`\`\`

To validate policy without launching Chromium:

\`\`\`bash
python skills/authenticated-browser-engine/scripts/crawl.py \
  --plan browser-plan.json --out unused.json --validate-only
\`\`\`

Authenticated Playwright contexts now also passively collect bounded XHR/fetch
endpoint metadata after a role has passed its authenticated-selector check.
The private `assessment-input.json` includes an `api_endpoints` inventory
with HTTP method, canonical in-scope URL **without query/fragment**, observed
role IDs and a capped observation count. No requests are replayed or generated
by this feature, and no headers, cookies, bodies, response payloads or token
parameters are stored. Discovery is not authorization proof: unobserved roles
are not assumed able to access the endpoint. At most 160 unique method/URL
entries are retained per run.

The output is compatible with ARTEX's existing opt-in offline-specialist bridge (\`ARTEX_SPECIALIST_REVIEW=1\`). It contains route/role visit evidence, session blockers, a shared browser request count, no raw cookies, no passwords, no HTML response bodies, and no claim that a route is secure. The coordinator can use it to prioritize missing authenticated coverage.

Current limitations: session restoration is optional and requires an operator-managed encryption key; the popup SSO flow is limited to declared test IdP form selectors, not general enterprise IdP automation. The browser request budget is local to this runner, not a universal quota over ARTEX's other network tools. CAPTCHA and hardware MFA are never bypassed.

## Encrypted role-specific browser session restoration

An operator may approve an encrypted snapshot vault. Generate a **random 32-byte key** locally and set it as a base64 value in \`ARTEX_BROWSER_VAULT_KEY\`; keep the key out of the plan, logs, repository, chat and bug bounty report. Session snapshots include browser cookies and local storage, so even encrypted files must be treated as sensitive credentials.

Example additional plan field:

\`\`\`json
"session_vault": {
  "enabled": true,
  "operator_approved": true,
  "directory": "data/browser-vault",
  "ttl_seconds": 3600
}
\`\`\`

The engine uses AES-256-GCM (the optional \`cryptography\` Python package). The encrypted state is bound to the test role, base URL, and exact allowed origins; invalid keys, corrupted snapshots and unsafe file types fail closed. A restored state is **not** trusted until the browser navigates to a declared protected route and observes the operator-declared authenticated marker. Failed restorations are discarded and a fresh test login is required. Never put the vault directory in a Git repository or send it to an issue tracker.

## Explicitly approved popup SSO

For a *test IdP* that uses a popup, put an \`sso\` object inside a role. Example:

\`\`\`json
"sso": {
  "operator_approved": true,
  "allowed_idp_origins": ["https://idp.lab.example.test"],
  "trigger_selector": "#start-sso",
  "username_selector": "#sso-email",
  "password_selector": "#sso-password",
  "submit_selector": "#sso-login",
  "username_env": "ARTEX_TEST_SSO_USER",
  "password_env": "ARTEX_TEST_SSO_PASSWORD"
}
\`\`\`

The IdP origin must be exact; it is allowed only for the operator-approved SSO login flow and never added to the application's tested-route inventory. All browser requests, including IdP requests, count against the **browser-specific** budget. The runner fills only the configured test login fields and verifies the relying-party authenticated marker. Unsupported consent screens, CAPTCHA, hardware passkeys, and unknown providers become blockers rather than bypass opportunities. The local Chromium smoke test includes a synthetic popup IdP and callback.

## ARTEX server-managed Chrome DevTools mode

This is a new, opt-in **server-owned integration**, separate from the standalone
Python browser runner. The server issues a temporary authenticated CDP endpoint,
holds the ARTEX shared-browser lease, checks operator takeover, and revokes the
token when the operation ends. The Python runner does not launch Chromium in
this mode. Only exact loopback ARTEX proxy endpoints are accepted.

**Operator configuration** (restart ARTEX after setting the environment):

\`\`\`text
ARTEX_SHARED_BROWSER=true
ARTEX_MANAGED_BROWSER_TIMEOUT_SECONDS=600
ARTEX_MANAGED_BROWSER_TASK_IDS=42,43
ARTEX_MANAGED_BROWSER_ORIGINS_T42=https://app.example.test,https://idp.lab.example.test
ARTEX_MANAGED_BROWSER_ORIGINS_T43=https://another-lab.example.test
ARTEX_MANAGED_BROWSER_PLAN_SHA256_T42=<lowercase SHA-256 of task 42 browser-plan.json>
ARTEX_MANAGED_BROWSER_PLAN_SHA256_T43=<lowercase SHA-256 of task 43 browser-plan.json>
\`\`\`

Only tasks whose numeric IDs appear in the server's own environment may use the
host tool \`run_managed_browser_plan\`. A worker cannot self-authorize by writing
a JSON file. When the native target gate is enabled, managed Chromium execution stays
**blocked by default**. `mode=check_pins` reports independently checked
origin-pin counts. An experimental pinned-proxy connection path can be enabled
only if `ARTEX_MANAGED_BROWSER_PINNED_EGRESS_ENFORCED=1` is explicitly
configured by the operator **after** independently restricting Chromium's
outbound sockets to ARTEX's loopback proxy at the OS firewall. The proxy
checks each new TCP connection via ARTEX's native pinned dialer and refuses
unknown origins. The environment flag is an operator assertion—not proof of
a correctly configured firewall. HTTPS CONNECT tunnels and existing live
connections have separate counting and revocation caveats.

**Mandatory independent origin policy:** In addition to the task-ID opt-in,
configure `ARTEX_MANAGED_BROWSER_ORIGINS_T<task-id>` in the ARTEX server
environment, listing every approved exact HTTP(S) origin separated by commas.
All application origins in the worker-writable plan and all declared popup
SSO IdP origins must be listed. Undeclared origins, wildcards, userinfo,
ambiguous ports and paths are rejected before the browser lease starts.
This is a managed-runner guard, not a universal network firewall, and it does
not replace native DNS/IP target pin approval.

**Mandatory full-plan integrity policy:** The operator must review the precise
task's `browser-plan.json` and set `ARTEX_MANAGED_BROWSER_PLAN_SHA256_T<task-id>`
to the **lowercase 64-digit SHA-256 of the complete file contents**, not its
path, copied text, or merely the allowed origins. This pins role selectors,
SSO, test account signup choices, navigation settings and request limits.
The server rejects an altered plan before execution; Python independently
compares the bytes it reads against the same digest before parsing. Both
`validate` and `run` modes enforce this approval.

Generate the digest **after** editing the plan, locally:

- Windows PowerShell: `(Get-FileHash -Algorithm SHA256 .\\browser-plan.json).Hash.ToLowerInvariant()`
- Linux/macOS: `sha256sum browser-plan.json` (use just its first field)

If you change the plan, review it again, generate a new digest, update the
ARTEX server environment and restart. The digest is not a cryptographic
signature and does not protect against an actor who can change the ARTEX
server's own environment or modify the running process; isolate the agent
executor account from server configuration in production.


When using the managed runner's encrypted session vault, the plan's
\`session_vault.directory\` must be \`browser-vault\` (a relative directory
inside this intent). Absolute and parent-directory paths are refused; the
session key is derived for this task only.

Place a \`browser-plan.json\` in the current intent directory
\`data/tasks/<task-id>/i<intent-id>/\`. It must contain exact
\`allowed_origins\`, test-account role selectors, a modest request budget,
and the additional root field:

\`\`\`json
"operator_approved_managed_browser": true
\`\`\`

The operator must approve that plan **and** authorize the task ID in the
server environment. The `validate` mode performs an offline policy
check without starting Chromium, issuing a CDP token, occupying a browser
lease or consuming the shared-browser tool-call allowance. Only `run`
needs the browser and is refused while the native target approval gate is
enabled. The worker calls \`run_managed_browser_plan\` with
\`{"mode":"validate"}\` first, then \`{"mode":"run"}\`.
Only the server may provide the CDP token; never supply it, a private URL, a
password, or a script as a tool argument.

When the native target-approval gate is enabled, the worker may request
`{"mode":"check_pins"}` on the same operator-approved plan. This performs
bounded DNS/host pin preflight checks using ARTEX's existing native target
interceptor and returns **counts only**: covered, awaiting approval, or
blocked origins. It does not open a browser, issue a CDP token, create a
target-approval request, or mark a target as executable. Use ARTEX's normal
target approval UI to authorize missing pins. **Even when every origin is
covered, managed Chromium execution remains disabled under the native gate**
until each browser connection can be forced through the existing pinned
dialer; a one-time hostname preflight alone cannot prevent DNS rebinding.

The backend forwards only test-account credential variables namespaced to the authorized task,
e.g. \`ARTEX_TEST_T42_MEMBER_EMAIL\` and \`ARTEX_TEST_T42_MEMBER_PASSWORD\` for task #42. A
plan cannot request a different task ID's variables. When the session vault is enabled,
ARTEX derives a separate AES-256 key per task from the operator's master
\`ARTEX_BROWSER_VAULT_KEY\`, without exposing the master to the runner. It does not forward the PostgreSQL
DSN, API keys, or ambient server secrets. The child runs as the configured
ARTEX executor identity. Test-account passwords and CDP tokens remain
sensitive even though stdout and stderr are not shown to the model.

The runner isolates roles into fresh browser contexts and applies the same
exact-origin request checks and bounded per-run request budget as standalone
mode. Human challenges are not bypassed: use ARTEX's normal
\`ask_operator\` handoff and shared-browser control. A disconnected/expired
lease fails the tool rather than launching an unmanaged browser.

The server-managed browser defaults to a **600-second** hard deadline
(previously 120 seconds) to accommodate multiple test roles and protected
routes. Operators may set `ARTEX_MANAGED_BROWSER_TIMEOUT_SECONDS` from
120 through 1800; invalid values fail closed. The deadline still cancels
a stuck runner and revokes its CDP access. It does not increase network
request allowances or permit CAPTCHA bypasses.

**Limitations:** The server-managed browser tool is only available when the
operator enables it. It has not yet been proven against external identity
providers, and the Python runner still accounts for HTTP requests locally.
The native MCP tool-call budget remains separate; no universal cross-tool
HTTP-request quota is claimed. Browser route visits are not security findings.

## Recovering an interrupted authenticated browser run

When the browser runner is launched with \`--out\`, it now writes an atomic
\`assessment-input.json\` checkpoint as navigation progresses, not only at the
end. A disconnected browser, expired CDP lease or process-level error leaves
\`run_status: interrupted\` and \`coverage_complete: false\`. The progress
stream likewise distinguishes interruption from successful completion.

When the **same intent** runs again within 24 hours with the same exact
allowed origins, roles, seed/protected paths, request cap and link-navigation
approval, the runner restores only the earlier **route inventory and already
spent request count**. It does *not* restore historical \`visited\`,
\`visited_authenticated\` or role-session evidence; authentication must be
verified again in a fresh browser context. If explicit automatic link
navigation was approved, previously discovered safe routes can be revisited.

Optional AES-GCM session snapshots can restore the test login, but the runner
checks the operator-declared authenticated marker on a protected route before
crediting any restored session. A failed restoration discards the old state;
it cannot be treated as a valid login.

Interrupted or partially written checkpoints cannot satisfy an ARTEX
authenticated-coverage goal. The native evidence guard and task dashboard now
require \`run_status: finished\` as well as fresh, role-by-route verified
coverage. The saved route inventory contains no cookies, credentials or raw
HTTP bodies; its file path remains private because routes can themselves be
sensitive. Checkpoint and vault writes use unpredictable atomic temporary
files so a leftover \`.tmp\` file cannot block resumption.

**Limitations:** An unexpected OS/process termination can preserve the last
checkpoint but not the final navigation. The engine may revisit already seen
pages on the next run; this is deliberate to avoid claiming that historical
visits prove current authentication. The request count is cumulative only
within the same resumed intent and not an ARTEX-wide HTTP-request quota.

## Optional multi-page login sequence

For a test provider whose login requires username → Next → password → Sign in, set `operator_approved_login_flow: true` on the role and supply at most ten `login_flow` steps with only `fill_username`, `fill_password`, `fill_otp`, `click`, and `wait_visible`, each with a fixed CSS selector. No arbitrary code, URL navigation, email content, secrets in the plan or challenge bypass is supported. Login success is still accepted only after the declared app-side authenticated selector is observed. The entire plan is pinned by the operator's SHA-256 in managed mode.

## Shared cross-process HTTP request reservations

If enabled in ARTEX server environment, `ARTEX_NETWORK_QUOTA_DB` must be an absolute SQLite file path in an existing operator-controlled directory, and `ARTEX_NETWORK_QUOTA_LIMIT` is the numeric per-task ceiling (1–10,000,000). The server passes these along with the numeric task ID to the managed runner. Each browser route request reserves one unit atomically before forwarding; unavailable or exhausted ledgers deny the request. Native browser MCP is disabled under this mode because a single MCP action can generate multiple unaccounted requests. This does **not** enforce universal quotas on arbitrary Bash programs, scanners, raw sockets or tools ignoring the managed gateway. Use an OS egress firewall and verified proxy enforcement for such a claim.

## Windows all-in-one executable

The `windows-self-contained` build in the enhanced Windows Actions workflow
embeds the versioned Python interpreter, its Playwright/cryptography wheels,
Chromium, Node.js, the Playwright MCP package, and all ARTEX skills into the
single executable `artex-selfcontained-windows-amd64.exe`. No separate pip,
npm or browser download should be necessary at user runtime. At first launch
the verified payload is unpacked into a user-local, hash-versioned runtime
cache; critical files are hashed against the compiled payload on subsequent
starts. `artex.exe -verify-bundled-runtime` runs an offline browser-launch and
Node/MCP CLI smoke test. The normal lightweight ZIP is unchanged and remains
a separate distribution. PostgreSQL and an LLM backend are still separate
services; see `docs/self-contained-windows.md`.

## WebSocket safety and request budgets

HTTP routing does not intercept WebSocket connections. ARTEX now registers
`browser_context.route_web_socket` **before** opening a page, with
`websocket_policy: "block"` as the default. Only an explicitly reviewed,
SHA-256-pinned plan with `websocket_policy: "bounded"` and
`operator_approved_websocket: true` can connect to a declared exact
application or IdP origin. Optional `max_websocket_frames` (1–1000;
default 100) and `max_websocket_message_bytes` (64–65536; default 16384)
bound the connection. Every outbound frame reserves shared task quota;
inbound frames and message sizes are also bounded. Denied origins or
exhausted budgets close the connection and do not generate remote traffic.
WebSocket frames are network operations, **not HTTP requests**, and their
separate accounting is conservative. Absent the Playwright routing API,
the browser runner fails closed rather than opening unfiltered sockets.
