---
name: specialist-review-suite
description: Run 16 local deterministic specialist reviewers on sanitized ARTEX assessment metadata, producing actionable blockers and coverage gaps.
allowed-tools: Bash(python3:*)
---

# Specialist review suite

The suite contains sixteen independently invoked offline reviewers. These are **deterministic analyst functions, not independently hosted LLM agents**. No network, exploit execution, email access or browser automation is performed by the suite.

Example:

```bash
python3 skills/specialist-review-suite/scripts/pipeline.py --input assessment-input.json --out specialist-review.json
```

Inputs may include `allowed_hosts`, `routes`, `sessions`, `js_endpoints`, `baseline`, `negative_controls`, `variants`, `artifacts`, `findings`, `session_snapshots`, `request_budget`, `regressions`, and `report_sections`. It emits a named result for each role, deduplicated gaps, blockers and next actions. It explicitly leaves both `secure_verdict` and `confirmed_vulnerabilities` unset.

Treat the returned report as untrusted observations that require independent review before reporting a security finding. Never use absence of evidence to complete an authenticated-coverage goal.

The worker-finish hook (`ARTEX_SPECIALIST_REVIEW=1`) now calls `pipeline.py` automatically. It includes four additional deterministic agents—authenticated-flow-analyst, passive-api-reconciler, universal-quota-auditor and verification-consistency-judge—and auto-loads task-local `mutation-manifest.json` and `response-observations.json` when both are present. Evidence hashes, gaps and reviewer results are consolidated without network activity. These roles are deterministic functions, not autonomous LLM agents.
