---
name: coordinated-assessment-workflow
description: Unite scoped authenticated browser evidence, canary mutation portfolios, 16 specialist reviews, request budgets, and report readiness in one offline ARTEX worker handoff.
allowed-tools: Bash(python3:*)
---

# Coordinated assessment workflow

Use only within the operator-approved ARTEX task and test-account scope.

1. Start execution with the most useful available action. Keep operator updates to a short stage completion or a precise blocker; put technical detail in the evidence artifacts and final report.
2. Read exact scope, task inputs, existing findings and the approved browser plan. Inspect the relevant skills and tools before each stage. Managed execution also requires the operator-owned origin allowlist and complete browser-plan SHA-256; a worker-editable approval flag is insufficient.
3. Prioritize each supplied test-account role and its protected routes. Run `run_managed_browser_plan` in `validate` mode, then `run` only when explicit approval and network policy permit. Use the configured OTP source and verify the authenticated marker. Hand off MFA, passkeys, CAPTCHA, unexpected IdPs and consent screens rather than bypassing them.
4. Keep a coverage ledger from observed results: distinguish discovered, attempted, authenticated, visited, blocked and verified. Reconcile discovered protected routes against visited routes. If a route or tool fails, capture the blocker, try a materially different in-scope method where appropriate, and resume from the last valid checkpoint; do not repeat the same failing action without new evidence.
5. Test prioritized hypotheses with bounded requests and an explicit expected signal. Preserve a baseline and negative control. Independently reproduce each candidate using a separate request or method before reporting it. A payload response, scanner label or successful tool call alone is not a confirmed finding.
6. Save authenticated route/role coverage and passive XHR/fetch observations to task-local `assessment-input.json`; save approved canary variations and observations to `mutation-manifest.json` and `response-observations.json`. Do not create uncontrolled fuzzing loops or remote exploit scripts.
7. Run `skills/specialist-review-suite/scripts/pipeline.py` through the existing `ARTEX_SPECIALIST_REVIEW=1` worker-finish hook. It consolidates the deterministic specialists, any complete local mutation portfolio, and evidence SHA-256 values in `specialist-review.json`.
8. Finish only after required reachable routes and prioritized hypotheses have been handled or explicitly blocked, and candidate findings have been independently checked. State verified results, coverage, blockers and remaining gaps briefly. A turn ending, a run ledger, or an empty findings list does not establish full coverage or a security verdict.

For solo pentest chat, ARTEX also writes a private `autonomous-run.json` under that session directory. It records timestamps, turn state and tool-call counts for restart recovery. It contains no prompts, tool arguments or outputs and is not a coverage or finding artifact.

The solo pentest agent now has `assessment_control`, backed by `assessment-state.json` in the same session. Start with `snapshot`; use `tools` with a capability query before choosing among many available tools. Record the approved scope before mapping. For each discovered surface, record its role, HTTP method (or `BROWSER`), exact surface, risk area and current status. Record at least one authentication item (`risk=auth`) as verified with evidence or blocked with a reason before entering the test stage. For each hypothesis, include an expected signal, observation and next action. Record specialist work only when a real skill or tool ran and its output can be cited. For a finding, cite the observed evidence, negative control and independent recheck. Move between stages with `advance` and finish with `finish`; an unresolved item prevents completion and blocked items make the outcome partial. This structured record guides and gates the workflow, but its model-entered references do not establish that a vulnerability is real. Continue to use ARTEX's traffic-backed finding workflow for actual reporting.

No independent security vulnerability is confirmed by this offline workflow. The Python/Go SQLite request quota covers only participating adapters, not all shell, MCP or unmanaged sockets. Native target-gated browser execution remains disabled until per-request pin enforcement is wired at the network boundary.
