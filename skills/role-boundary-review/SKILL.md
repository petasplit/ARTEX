---
name: role-boundary-review
description: Map observed privileges to declared roles without making unverified authorization claims.
allowed-tools: Bash(python3:*)
---

# role boundary review

Map observed privileges to declared roles without making unverified authorization claims.

## Input contract

Work from locally saved, sanitized JSON metadata: `sessions,findings`. Use only the current ARTEX task and declared authorization. Do not send requests as part of the review; do not read raw passwords, cookies, tokens or personal data.

## Analysis

Consult `skills/specialist-review-suite/scripts/reviewers.py` (where the role is supported) and `skills/adaptive-payload-engine/scripts/engine.py` (for local parser variations). Preserve the distinction between discovered, visited, security-tested and independently verified. When inputs are missing, record a gap; never infer that untested application areas are safe. For any novel mutation, require parser-context evidence and repeated controls before describing behavior.

## Output contract

Write a bounded report containing `role_boundary_gaps`, evidence hash references, limitations and next actions. Avoid claiming vulnerabilities from response-code changes or source-code patterns alone. Only use scoped authorized interactions through ARTEX's existing network tools.
