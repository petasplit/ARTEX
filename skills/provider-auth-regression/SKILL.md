---
name: provider-auth-regression
description: Validate bounded test-account sign-in workflows against saved provider contract fixtures and authorized staging tenants, with human-mediated challenge handoff.
allowed-tools: Bash(python3:*)
---

# Provider authentication regression

Build separate test-only configurations for password login, username-then-password, approved SSO popup, OTP form, and encrypted session restoration. Use `skills/authenticated-browser-engine/scripts/auth_flow.py` for a bounded `login_flow` with only `fill_username`, `fill_password`, `fill_otp`, `click`, and `wait_visible`. The form sequence must have at least one declared user field, password field and submit click and at most ten steps. The operator approves and hashes the entire plan before managed execution.

Run synthetically against the repository's own browser smoke fixtures before trying a **staging tenant under the operator's control**. For each identity provider (e.g. Keycloak, Okta, Entra ID, Auth0 or Cognito), record the configured version, tenant policy, observed redirect/popup type, successful authenticated marker, token refresh/expiry observations, and any missing supported steps. These names are examples of candidate environments, not claims of real provider coverage.

Never automate credential stuffing, challenge bypass, unauthorized account creation, recovery-code use or consent escalation. Unavailable real tenant credentials and human challenges are blockers, not passes. Do not record test passwords, OTP values, cookies or session tokens in reports.

## Provider contract harness

`python3 skills/provider-auth-regression/scripts/provider_suite.py --contract staging-contract.json --out provider-validation.json` validates a contract offline. Supported metadata classes: keycloak, auth0, okta, entra-id, cognito, custom. A contract must declare `environment: staging`, `operator_approved: true`, and a complete `browser_plan` for authorized test accounts. To actually exercise an operator-owned staging tenant, also pass `--execute-staging`, set `ARTEX_PROVIDER_REGRESSION_APPROVED=1`, and configure the shared task quota. Real-provider testing has not been performed automatically or verified on external tenants; the default remains offline validation.

## Independent staging authorization (required for live execution)

Before enabling `--execute-staging`, an operator must approve the **exact bytes**
of the test contract and configure the execution environment with
`ARTEX_PROVIDER_CONTRACT_SHA256` (lowercase SHA-256 of that file) and
`ARTEX_PROVIDER_STAGING_ORIGINS` (comma-separated exact application and
IdP origins), in addition to `ARTEX_PROVIDER_REGRESSION_APPROVED=1`
and the task-scoped shared network quota. The runner refuses edited contracts
or origins absent from that independent list. Keep the operator configuration
outside agent-writable workspaces; this Python preflight does not constitute
a native firewall or IP pin enforcement mechanism.
