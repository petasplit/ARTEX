---
name: controlled-parser-mutations
description: Generate bounded context-specific, locally roundtripped canary encodings and select diverse variations only with repeatable controls.
allowed-tools: Bash(python3:*)
---

# Controlled parser mutation portfolio

Operate `skills/adaptive-payload-engine/scripts/engine.py` offline with a harmless canary seed. It now includes additional percent-encoding case variants, JSON escaped slashes/angle brackets, XML numeric decoders, HTML-escaped attributes and Unicode normalization alternatives. Enforce per-context compatibility, candidate count and mutation depth bounds. An encoded canary is not a vulnerability payload or evidence of filter bypass.

Use `portfolio.py` with two or more stable baseline samples and stable negative controls to rank reproducible differences. A difference in status, response fingerprint or latency remains a lead. Never mark a finding without an independent proof of security impact. Save the generated `mutation-manifest.json` and controlled `response-observations.json` in the same task intent to feed the coordinated specialist pipeline.

Do not automatically replay permutations on production targets. Network testing requires explicit scope, rate/request budgets, target approval and user-controlled test accounts.
