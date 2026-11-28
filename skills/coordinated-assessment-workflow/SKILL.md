---
name: coordinated-assessment-workflow
description: Unite scoped authenticated browser evidence, canary mutation portfolios, 16 specialist reviews, request budgets, and report readiness in one offline ARTEX worker handoff.
allowed-tools: Bash(python3:*)
---

# Coordinated assessment workflow

Use only within the operator-approved ARTEX task and test-account scope.

1. Read the task's exact scope and approved browser plan. Never assume a worker-editable approval flag suffices: managed execution requires the operator-owned origin allowlist and complete browser-plan SHA-256.
2. Run `run_managed_browser_plan` in `validate` mode, then `run` only if explicit approval and network policy permit. Use human handoff for MFA, passkeys, CAPTCHA, unexpected IdPs and consent screens.
3. Save authenticated route/role coverage and passive XHR/fetch observations to the task-local `assessment-input.json`; never confuse discovery with proof of access.
4. If safe canary variations were evaluated, save `mutation-manifest.json` and `response-observations.json` with repeated baseline and negative controls. Do not create remote exploit scripts or uncontrolled fuzzing loops.
5. The existing `ARTEX_SPECIALIST_REVIEW=1` worker-finish hook runs `skills/specialist-review-suite/scripts/pipeline.py`. It consolidates all sixteen deterministic specialists, the local mutation portfolio when both inputs are present, and evidence SHA-256 values in `specialist-review.json`.
6. Unvisited routes, incomplete authentication, missing controls, invalid provenance and unverified request quotas remain explicit gaps, never a security verdict.

No independent security vulnerability is confirmed by this offline workflow. The Python/Go SQLite request quota covers only participating adapters, not all shell, MCP or unmanaged sockets. Native target-gated browser execution remains disabled until per-request pin enforcement is wired at the network boundary.
