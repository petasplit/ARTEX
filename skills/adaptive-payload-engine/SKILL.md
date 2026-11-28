---
name: adaptive-payload-engine
description: Generate and rank bounded, reproducible, context-aware input variants for authorized security test accounts; offline only, with evidence-based controls.
allowed-tools: Bash(python3:*)
---

# Adaptive Payload Engine

This skill is an **offline mutation and observation-analysis tool**, not an autonomous exploit runner. It accepts only operator-provided seeds (default: a benign canary). It does **not** send requests, bypass authentication, or treat WAF errors as successful exploits. It is appropriate for input normalization, parser behavior, validation consistency, and controlled negative testing.

## Generate typed variants

Use a deliberately harmless seed and a parser context that matches the *actual input sink*. Avoid applying generic transformations without first identifying the serialization layer.

\`\`\`bash
python3 skills/adaptive-payload-engine/scripts/engine.py generate \
  --context url-query --seed "ARTEX_CANARY_123" --depth 2 \
  --limit 48 --rng-seed 17 --out payload-manifest.json
\`\`\`

Contexts: url-query, url-path, form, json-string, graphql-string, javascript-string, html-attribute, xml-attribute, http-header, unicode-text, multipart-name.

Each record contains a deterministic ID, transformation chain, local round-trip check, and the number of decoding stages. A two-stage match **is not** equivalent to a one-stage match on a real target. Never claim semantic equivalence without verifying the target's actual parser.

## Rank controlled observations

Provide sanitized HTTP metadata collected by the authorized target-aware tools:

\`\`\`json
{
  "baseline": [
    {"status": 200, "response_sha256": "same", "content_type": "text/plain"},
    {"status": 200, "response_sha256": "same", "content_type": "text/plain"}
  ],
  "variants": {
    "<variant-id>": [
      {"status": 400, "response_sha256": "different", "content_type": "text/plain"},
      {"status": 400, "response_sha256": "different", "content_type": "text/plain"}
    ]
  }
}
\`\`\`

\`\`\`bash
python3 skills/adaptive-payload-engine/scripts/engine.py rank \
  --manifest payload-manifest.json --feedback observations.json \
  --out mutation-review.json
\`\`\`

Only repeatable *response differences* are prioritized. There is no "vulnerable" verdict. Any follow-up network testing must respect the program's scope, rate limits, test-account ownership, and traffic recording. Capture a baseline and a negative control before claiming evidence.

## Agent handoff

The ARTEX worker may generate a local manifest and record its exact SHA-256, context, and bounded transformation history. An evidence reviewer should reject any claim that an encoding is "WAF bypass" without controls demonstrating a meaningful, reproducible security impact. The planner should request authenticated coverage evidence when a route has only been discovered anonymously.
