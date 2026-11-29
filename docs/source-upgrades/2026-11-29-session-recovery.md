# Session recovery and cross-role browser coverage

Source baseline: `5f89944ef579b802fc96e598f05cbaf02fc7876b`. This milestone changes source only. It creates no new executable and leaves the final release build deferred.

## Findings and fixes

### Expiry detection and bounded renewal

The old navigation loop skipped redirects and non-success HTTP responses before checking the authenticated marker. A redirect to a login page could therefore leave the session labelled authenticated. The remaining route gaps might prevent completion, but the recorded reason and recovery behavior were wrong.

The new `role_navigation.py` helper checks the response and marker together. HTTP 401, or a successful/redirected response lacking the expected authenticated marker, causes session invalidation. Ordinary 400/403/404/500/503 responses do not by themselves establish expiry and do not trigger repeated logins. Failed or redirected routes retain a structured navigation-failure reason and receive no visit credit.

`max_reauth_per_role` is a new optional plan setting:

| Value | Behavior |
|---|---|
| `0` | Detect expiry and stop that role without automatic renewal |
| `1` | Default: at most one renewal attempt per role per browser run |
| `2` | At most two renewal attempts per role per browser run |

Other values, strings and booleans are rejected. Boolean page/request budgets, previously accepted as integers by Python, are also rejected.

Renewal closes the old context, creates a fresh isolated context with the same scope and quota gates, runs the existing declared login flow, checks authentication, and updates the encrypted vault when enabled. It always disables signup: session renewal cannot create a second account. A failed login, missing OTP, challenge, vault write failure or lost browser connection remains an explicit blocker. Browser connection loss does not initiate a new login in an uncertain transport state.

The page-attempt budget is shared across the original session and retries. The HTTP ledger and shared request quota remain in effect; renewal does not reset them. Every page attempt is paced, including error and redirect paths. This is navigation pacing, not a universal rate governor for all browser subresources or subprocess sockets.

### Coverage invalidation and revisits

On expiry, all earlier visit credit for that role is removed before renewal starts. Other roles retain their own visit records. Passive API observations remain discovery metadata and do not reestablish authenticated test coverage.

After a successful renewal the runner revisits that role's already-authorized inventory within the remaining page budget. If the budget is insufficient, the assessment remains incomplete. This deliberately conservative policy requires current-session visits; it can produce partial coverage on an application whose session lifetime is shorter than the route traversal.

The existing incomplete-run inventory/request-counter digest remains compatible under the default renewal setting. Explicit non-default renewal limits become part of the digest. Older visit/authentication credit is never imported as evidence.

### Cross-role inventory handoff

Later roles previously queued declared seeds and inventory from a prior checkpoint but could miss routes discovered by an earlier role in the current run, especially when the later role's UI did not expose the same links.

With the existing `crawl_discovered_links` and `operator_approved_link_navigation` approvals, later roles now receive the current shared route inventory. Exact origin checks and action-shaped URL exclusions still apply. No visit or authentication credit is shared between roles. Without those approvals, the runner keeps to its declared paths.

### OTP and cleanup continuity

Each renewed login gets a fresh OTP issuance boundary while sharing the role's in-memory consumed-code fingerprints with its earlier attempt. This prevents reuse of a code already consumed during the same run. It is not cross-process OTP replay storage, automatic challenge discovery, or a mailbox integration.

Role cleanup now closes the active browser context even if saving the final role-progress event fails. Interruption is recorded where persistence remains available; the failure cannot become a clean completed run. Exceptions and private vault error text are not copied into the report.

### Planner and dashboard consistency

New progress stages report session expiry, renewal start and renewal success. The planner and server API use one shared Go allowlist for these status labels, while the UI maps them to concise status text. Unknown stage strings are rejected instead of being reflected into output.

The planner previously selected older browser-progress intent directories in filename order. It now selects the newest valid numeric intent IDs first, rejects noncanonical directory names and keeps its existing eight-summary cap. Progress remains untrusted status metadata, not evidence of a vulnerability or a completed assessment.

## Validation

- 93 browser-engine unit/integration tests passed. The new runner integration tests inject a simulated browser transport; they exercise context replacement/cleanup, vault refresh, preserved OTP blockers, checkpoint interruption and shared OTP-consumption state.
- Four provider-contract and 11 offline specialist tests passed.
- Full affected Go package tests passed for `agent`, `server` and `browsercoverage`; targeted planner/browser-API race tests and `go vet` passed.
- TypeScript `tsc --noEmit --incremental false` and the three frontend polling tests passed.
- `git diff --check` passed.

Regression coverage includes redirected expiry, repeated expiry, renewal disabled, marker-preserving permission denial, error pages without markers, page/request limits, role-isolated invalidation, recovery without authenticated state, no duplicate signup, vault-write failure, progress-write failure, cross-role inventory, OTP replay within the run, digest compatibility, newer-intent selection and stage sanitization.

No live Chromium or external identity-provider run, configured PostgreSQL integration run, Windows startup test, or model-inference benchmark was performed in this milestone. Database-dependent Go tests can skip when PostgreSQL is not configured. These checks establish source workflow behavior under controlled dependencies, not universal provider reliability.

## System-wide review follow-up

The [22-area system review](2026-11-29-system-review.md) remains the architecture-wide backlog. This milestone advances its authentication, OTP, session-lifecycle, browser-coverage, recovery, budget/loop and dashboard items. Their remaining limits stay explicit:

| Area | Remaining work |
|---|---|
| Authentication/signup | Variable form discovery, account identity verification and provider-specific fixtures |
| OTP | Mailbox adapters, server challenge discovery and durable consumption policy |
| Session lifecycle | Live provider renewal tests and handling of transport interruption or concurrent operator takeover |
| Browser coverage | Capture-backed visit attestation and approved mission/runner denominator binding |
| Recovery | Cross-process checkpoint ownership, storage failure recovery and task/solo handoff |
| Budgets/loops | Unified typed failure classification and progress-aware scheduling across all tools |
| Dashboard | Unified mission/blocker panel and freshness semantics across task and solo paths |

Startup readiness, tool/dependency diagnostics, API schemas and business workflows, SPA action graphs, causal proof validators, evidence/report linkage, context-compaction survival, provider quality measurement, OS egress verification, Windows isolation, packaged runtime testing, actual model benchmarks and PostgreSQL integration also remain open as described in the full review.

This source review does not establish that every source line or every external workflow has been exhaustively validated. Further upgrade rounds and the later candidate validation phase remain necessary before the final executable.

## Follow-up: progress output and plan preflight

The progress recorder now writes via a private, unique temporary file in the output directory and atomically replaces the snapshot. It rejects a symlink at the output or immediate parent, and a stale predictable `.tmp` symlink cannot redirect progress data. It also rejects boolean counters, which Python otherwise treats as integers. The existing report checkpoint already used unique private temporary files; this change brings progress output into line with that behavior.

Navigation timeout and link cap now pass through the same plan validator used by `--validate-only`. Strings and booleans cannot be coerced into those limits, and invalid plans fail before writing `run_started` or a resumable checkpoint. The validator also rejects a boolean delay. This preflight prevents a configuration error from being represented as an interrupted assessment.

The browser-engine suite passed 95 tests after this follow-up, including output-link and stale-temporary-file cases and invalid-limit preflight. `git diff --check` passed. Cross-process checkpoint ownership, adversarial concurrent filesystem mutation, and durability under machine power loss remain open work; the changes do not claim those properties.
