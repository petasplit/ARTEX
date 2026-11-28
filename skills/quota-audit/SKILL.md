---
name: quota-audit
description: Compare observed network request totals with the operator-approved task budget.
allowed-tools: Bash(python3:*)
---

# quota audit

Compare observed network request totals with the operator-approved task budget.

## Input contract

Work from locally saved, sanitized JSON metadata: `request_budget`. Use only the current ARTEX task and declared authorization. Do not send requests as part of the review; do not read raw passwords, cookies, tokens or personal data.

## Analysis

Consult `skills/specialist-review-suite/scripts/reviewers.py` (where the role is supported) and `skills/adaptive-payload-engine/scripts/engine.py` (for local parser variations). Preserve the distinction between discovered, visited, security-tested and independently verified. When inputs are missing, record a gap; never infer that untested application areas are safe. For any novel mutation, require parser-context evidence and repeated controls before describing behavior.

## Output contract

Write a bounded report containing `quota_status`, evidence hash references, limitations and next actions. Avoid claiming vulnerabilities from response-code changes or source-code patterns alone. Only use scoped authorized interactions through ARTEX's existing network tools.
