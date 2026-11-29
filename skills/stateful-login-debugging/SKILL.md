---
name: stateful-login-debugging
description: Diagnose normal SSO, OTP, MFA and login state blockers without bypassing access checks.
allowed-tools: Bash(python3:*)
---

# stateful login debugging

Diagnose normal SSO, OTP, MFA and login state blockers without bypassing access checks.

## Input contract

Work from locally saved, sanitized JSON metadata: `sessions,session_snapshots`. Use only the current ARTEX task and declared authorization. Do not send requests as part of the review; do not read raw passwords, cookies, tokens or personal data.

## Analysis

Consult `skills/specialist-review-suite/scripts/reviewers.py` (where the role is supported) and `skills/adaptive-payload-engine/scripts/engine.py` (for local parser variations). Preserve the distinction between discovered, visited, security-tested and independently verified. When inputs are missing, record a gap; never infer that untested application areas are safe. For any novel mutation, require parser-context evidence and repeated controls before describing behavior.

## Output contract

Write a bounded report containing `authentication_blockers`, evidence hash references, limitations and next actions. Avoid claiming vulnerabilities from response-code changes or source-code patterns alone. Only use scoped authorized interactions through ARTEX's existing network tools.
