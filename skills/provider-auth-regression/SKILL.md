---
name: provider-auth-regression
description: Validate bounded test-account sign-in workflows against saved provider contract fixtures and authorized staging tenants, with human-mediated challenge handoff.
allowed-tools: Bash(python3:*)
---

# Provider authentication regression

Build separate test-only configurations for password login, username-then-password, approved SSO popup, OTP form, and encrypted session restoration. Use `skills/authenticated-browser-engine/scripts/auth_flow.py` for a bounded `login_flow` with only `fill_username`, `fill_password`, `fill_otp`, `click`, and `wait_visible`. The form sequence must have at least one declared user field, password field and submit click and at most ten steps. The operator approves and hashes the entire plan before managed execution.

Run synthetically against the repository's own browser smoke fixtures before trying a **staging tenant under the operator's control**. For each identity provider (e.g. Keycloak, Okta, Entra ID, Auth0 or Cognito), record the configured version, tenant policy, observed redirect/popup type, successful authenticated marker, token refresh/expiry observations, and any missing supported steps. These names are examples of candidate environments, not claims of real provider coverage.

Never automate credential stuffing, challenge bypass, unauthorized account creation, recovery-code use or consent escalation. Unavailable real tenant credentials and human challenges are blockers, not passes. Do not record test passwords, OTP values, cookies or session tokens in reports.
