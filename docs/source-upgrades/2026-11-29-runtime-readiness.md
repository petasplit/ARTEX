# Runtime readiness inventory

Source continuation from `44520daceb2406613e9acab3cdf969c8f375bb0a` on `source/assessment-integrity-20261129`. No executable is built in this upgrade round.

## What changed

`GET /api/readiness` is now an authenticated, no-store operator endpoint. The System Settings page shows its snapshot and refreshes it on demand. The inventory separates runtime observations from configuration claims:

| Component | Reported evidence | What the state does not claim |
|---|---|---|
| Backend | Request reached the running handler | Background workers are all healthy |
| PostgreSQL | Existing one-second cached readiness ping | Every query, migration, archive or transaction works |
| Global LLM | A global active provider is installed | Provider endpoint is reachable, model is callable, or task-specific model bindings work |
| Skills | Confined loader can load the skill directory and count entries | Every agent has each skill bound or every referenced script/dependency works |
| MCP | Aggregate configured/enabled counts, cached-tool count, and last stored connection outcomes | A live MCP session exists; last connection outcomes may be old |
| Traffic capture | Capture setting and traffic-proxy instance exist | Proxy listener accepts traffic or target traffic is currently being captured |
| Shared browser | ARTEX managed Chromium process is running when enabled | Private per-agent Playwright browser is installed or a live page works |
| Agent isolation | Startup isolation self-test result | Windows confinement has been independently established if the platform check is unavailable |

The endpoint never decrypts MCP configuration and returns no server names, commands, URLs, environment values or raw connection errors. It does not call provider APIs or launch MCP processes. That keeps status reads read-only, bounded and free of model charges or configured command execution. MCP counts are obtained through a dedicated aggregate database query.

## System-wide follow-up map

This adds operator visibility to the startup, dependency and tool-availability findings in the [system-wide review](2026-11-29-system-review.md). It does not make all connected capabilities work automatically or assert an end-to-end-ready verdict. The next improvements remain:

| Area | Next concrete work |
|---|---|
| Provider health | An explicit, operator-triggered, cost-aware model connectivity check with per-profile result and timeout; never run it as a page-load side effect |
| Tool callability | Safe local fixture checks for built-in and skill tools, plus a separate operator-approved MCP connection test; do not execute arbitrary configured commands during passive readiness collection |
| Per-agent wiring | Compare declared agent visibility and skill-gated MCP bindings against loaded/cached tools, then show missing bindings without exposing credentials |
| Browser packaging | Verify bundled Python, Playwright, Chromium and skill manifest at startup and show their actual versions/verification result in this inventory |
| Traffic capture | Expose listener state from the proxy lifecycle itself instead of inferring it from an initialized instance |
| Isolation | Run and report platform-specific isolation probes on Windows; distinguish unsupported tests from passed tests |
| Mission readiness | Bind readiness results to the task's chosen agents, model chain, skills, scopes, browser mode, budgets and evidence requirements before starting work |
| Evidence integrity | Link browser route visit records to captured traffic references and the approved route denominator |
| Scheduling and recovery | Integrate checkpoint ownership with task/solo intent generation, classify retryable failures and expose remaining work |
| Authenticated workflows | Test login and renewal against local provider fixtures and then approved external identity providers; keep OTP and CAPTCHA blockers explicit |
| Quality measurement | Add repeatable authenticated model benchmark runs and measure complete route coverage, valid findings, evidence strength, false positives and runtime |
| Release validation | PostgreSQL integration, packaged Windows startup, embedded runtime smoke test, tool/dependency checks and provenance from the exact source revision |

These items cover readiness and execution dependencies across startup/configuration, task planning, tools/skills, authentication, browser coverage, API/SPA discovery, verification, reporting, persistence, context/memory, provider quality, budgets, scope, dashboard, secrets/isolation, packaging, benchmarks and database integration. The architecture review remains a backlog; no source inspection proves every external provider or every path is fully reliable.

## Verification and limits

The Go files were formatted with `gofmt`, and `git diff --check` passed. Tests and compiler checks were not run in this round. The previous checkpoint milestone's 99 browser-engine tests remain evidence only for that earlier code. The Linux Playwright integration suite previously could not launch because the bundled environment lacks its Chromium headless-shell binary. This readiness endpoint and UI therefore still need the normal Go/API and TypeScript checks plus a Windows packaged-runtime test before the final executable.
