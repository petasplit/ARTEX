---
name: browser-assessment-export
description: Convert operator-supplied HAR data and verified browser-navigation observations into a sanitized ARTEX per-intent specialist input.
allowed-tools: Bash(python3:*)
---

# Browser Assessment Export

**Offline only.** Export HAR metadata without copying tokens, cookies, query parameters, response bodies or private user records. Use exact host allowlisting.

\`\`\`bash
python3 skills/browser-assessment-export/scripts/from_har.py \
  --har private-capture.har --allowed-host app.example.test \
  --visits verified-navigations.json --sessions session-checks.json \
  --out assessment-input.json
\`\`\`

The output should be saved as \`tasks/<task-id>/i<intent-id>/assessment-input.json\`. When \`ARTEX_SPECIALIST_REVIEW=1\`, a completed ARTEX worker can automatically invoke the offline specialist review, which creates \`specialist-review.json\` in the same directory. The planner consumes bounded gaps from the latter.

HAR requests reveal observed network routes, **not verified navigations or security-tested endpoints**. Authenticated state is unknown unless separately verified. Store raw HAR files securely and never commit them or passwords to GitHub. This skill neither creates accounts nor solves MFA/CAPTCHA challenges.
