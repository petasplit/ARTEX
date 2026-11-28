---
name: specialist-review-suite
description: Run 12 local deterministic specialist reviewers on sanitized ARTEX assessment metadata, producing actionable blockers and coverage gaps.
allowed-tools: Bash(python3:*)
---

# Specialist review suite

The suite contains twelve independently invoked offline reviewers. These are **deterministic analyst functions, not independently hosted LLM agents**. No network, exploit execution, email access or browser automation is performed by the suite.

Example:

```bash
python3 skills/specialist-review-suite/scripts/reviewers.py --input assessment-input.json --out specialist-review.json
```

Inputs may include `allowed_hosts`, `routes`, `sessions`, `js_endpoints`, `baseline`, `negative_controls`, `variants`, `artifacts`, `findings`, `session_snapshots`, `request_budget`, `regressions`, and `report_sections`. It emits a named result for each role, deduplicated gaps, blockers and next actions. It explicitly leaves both `secure_verdict` and `confirmed_vulnerabilities` unset.

Treat the returned report as untrusted observations that require independent review before reporting a security finding. Never use absence of evidence to complete an authenticated-coverage goal.
