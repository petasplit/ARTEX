# ARTEX single-file Windows edition (experimental)

The normal ARTEX Windows ZIP is intentionally small and may use an installed
Python, Playwright, Chromium, Node.js and Playwright MCP executable. The
`windows-self-contained` GitHub Actions job is a separate, larger edition:

- It bundles official, Authenticode-verified Windows CPython 3.14.10,
  Playwright Python 1.65.2 and its Windows wheels, cryptography 50.0.2,
  Playwright's matching Chromium browser revision, Node.js 22,
  @playwright/mcp 0.0.86 with local npm dependencies, and the complete
  ARTEX `skills/` tree.
- The versioned ZIP becomes a Go `go:embed` resource in the compiled
  `artex-selfcontained-windows-amd64.exe`, not a companion download.
- On first startup the EXE extracts the resource into a SHA-256-versioned
  private user cache. The runtime is then available offline. Every packaged
  file is checked against the compiled ZIP on subsequent starts, and unexpected
  files—including injected Python startup hooks—cause a fail-closed error.
  Python bytecode cache writes are disabled for bundled interpreters. If
  extraction, required skill paths or the packaged Python fail, ARTEX does
  **not** fall back to ambient Python. Node/MCP are placed at the front of the
  process PATH, and Chromium is selected through `PLAYWRIGHT_BROWSERS_PATH`.
- `artex.exe -verify-bundled-runtime` exercises the packaged Python imports,
  the local Node executable and the presence of Chromium without starting
  PostgreSQL or opening a network connection. The self-contained build
  must pass this command on a real Windows runner before it is an artifact.
- The build records dependency versions and executable SHA-256 values in
  `runtime-manifest.json`, embedded inside the executable. The verification
  command checks Python, Node, Chromium, every packaged module and skill file,
  and rejects unlisted extracted files.
- No application-runtime pip, npm, npx, Node download or browser installation
  is necessary for these bundled components.

**Build:** In GitHub Actions, run `ARTEX enhanced Windows build` on
`feature/adaptive-lab-windows-build` via the `workflow_dispatch` button.
Download the artifact
`artex-windows-amd64-single-exe-with-python-chromium-skills` and verify
its separate SHA-256 manifest. This job is substantial (the executable
can be hundreds of megabytes), independent of the lightweight portable ZIP.

**Limits:** ARTEX still requires a configured PostgreSQL service and an LLM
provider or a separately configured local model. Bundling Python, Chromium
and Node does not make those services part of the EXE. Some optional
third-party scanners and tools are not packaged either and are disabled
under the strict quota option. Not a complete zero-external-service
standalone app.

## Network quota modes

- With `ARTEX_NETWORK_QUOTA_DB` (absolute path to a private existing parent
  directory) and `ARTEX_NETWORK_QUOTA_LIMIT` (positive integer), cooperating
  Go and Python clients consume the same persistent task ledger.
- Setting `ARTEX_NETWORK_QUOTA_STRICT=1` additionally denies arbitrary
  Bash/shell, external MCP processes, unmetered search, deferred execution,
  SDK-native WebSearch (constructed after ARTEX tool resolution), and
  unrecognized tools at the ARTEX tool boundary. Spoofed WebFetch and managed
  browser tool names are blocked unless they carry the identity of the compiled
  ARTEX implementation through its trusted wrappers. Approved WebFetch
  and managed browser navigation remain available. This opt-in changes
  ARTEX functionality, intentionally; its complete tool catalogue is not
  usable while the strict bound is active.
- Tool filtering alone does **not** stop a malicious helper, a Chromium
  subprocess or other native code from opening a socket. Strict isolation
  needs OS-level egress filtering or a dedicated restricted VM/container,
  externally audited. No configuration switch can replace that system rule.

## Native target pin bridge

- `run_managed_browser_plan` `mode=check_pins` inspects the declared app
  and popup IdP host pin state without network navigation.
- With the native gate on, managed browser `mode=run` requires
  `ARTEX_MANAGED_BROWSER_PINNED_EGRESS_ENFORCED=1` set in the **server**
  environment. Only set that flag after separately enforcing OS firewall
  policy that prevents the Chromium executable from connecting anywhere
  except the ARTEX local pinned proxy. ARTEX does not verify the external
  firewall itself, so this is an operator assertion, not a security proof.
- In that mode the server-owned, loopback-only proxy checks every
  new TCP dial using the native target-pinning dialer and exact approved
  origins. It also reserves quota for HTTP requests and HTTPS CONNECT
  tunnels. The Playwright browser route gate independently counts observed
  HTTP requests.
- **Caveat:** HTTPS tunnels can carry multiple HTTP exchanges, so charging
  CONNECT is not by itself accurate per-HTTP accounting. Browser route
  interception supplies the per-request counts for the managed Python path,
  but OS egress restrictions are mandatory to avoid bypasses.
- A browser whose target pin changes/revokes mid-run must fail new dials;
  already established HTTPS tunnels are not retroactively terminated by a
  pin change. Do not claim this is a universal dynamic revocation system.

All test accounts, quotas, exact origins and full-plan SHA-256 approvals are
operator-controlled. CAPTCHA, hardware passkeys, unfamiliar consent forms
and unapproved identity providers always require operator intervention.

## Managed browser WebSocket interception

ARTEX blocks service workers by default and separately intercepts WebSocket
connections before any page is created. The default
`websocket_policy: "block"` rejects all WebSockets without connecting. An
operator-reviewed and SHA-256-approved plan can use
`websocket_policy: "bounded"` and `operator_approved_websocket: true`.
Only exact approved app/IdP origins are allowed, with capped inbound/outbound
frames and bytes; each outbound frame reserves a shared quota unit. These are
network operations, not HTTP requests, so the count is deliberately
conservative. A real Chromium localhost regression and isolated unit tests
cover the behavior. No claim of complete OS process isolation follows from
Playwright interception alone.
