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

The solo pentest agent has `assessment_control`, backed by `assessment-state.json` in the same session.

- Start with `snapshot` and continue from its prioritized `resume_queue`. Use `resume` with `offset`, `limit` (up to 100), `category` and `status` for further pages. Keep paging until `next_offset` is null. Refresh the queue after completing work; offsets describe the current snapshot, not a durable cursor.
- Record the approved scope before mapping. Record each surface's role, HTTP method (or `BROWSER`), exact surface, risk area and status. Use `tools` with a capability query to select available tools.
- Use `import_browser` to reconcile roles and route visits, then `review` for the offline specialist suite. Specialist evidence must reference the exact current browser input digest. Changed or expired inputs require fresh review; stale completed entries appear in the recovery queue.
- Before a marker-based test, register the hypothesis's expected behavior, exact 4-80 byte marker and next action. Its tool calls must start after registration. Changes to the marker or expected behavior create a new revision and invalidate earlier signal checks and findings.
- Run the evidence request, a negative control with different inputs, and an independent recheck. The recheck may repeat the evidence request. The finding must reference the same evidence as its verified hypothesis. The negative control must differ from both positive calls.
- A verified hypothesis needs a recorded positive marker check. A marker-based rejection needs a recorded negative check. Missing, failed, empty or oversized outputs are unknown and cannot be negative controls. Duplicate events cannot replace earlier observations or rescore them under a new revision.
- Tool input/output fingerprints cover at most the first 1 MiB. The checkpoint does not duplicate raw tool arguments or output. Literal matching concerns tool output text, which may contain echoed requests; it is not semantic proof. Inspect traffic and application context and use ARTEX's traffic-backed finding workflow for reporting.
- Completed records cite `tool:<id>` from `evidence`, or an imported browser/specialist report. Advance with `advance` and end with `finish`. Unresolved work prevents completion; explicit blockers make the outcome partial. Adding or updating work reopens the assessment. Rejected commands and failed checkpoint writes roll back the in-memory plan.

Older checkpoint signal records are invalidated on migration because they do not establish the new call-ordering and output-completeness requirements. Coverage and hypotheses remain available for recovery; evidence requiring those signals must be collected again.


No independent security vulnerability is confirmed by this offline workflow. The Python/Go SQLite request quota covers only participating adapters, not all shell, MCP or unmanaged sockets. Native target-gated browser execution remains disabled until per-request pin enforcement is wired at the network boundary.
