package agent

// Browser execution stays behind ARTEX's existing scoped, reviewed Bash tool.
// This instruction only tells the worker how to use the opt-in, operator-owned
// browser plan, and why a route inventory is not a security conclusion.
func authenticatedBrowserGuide() string {
	return "\n\n**Authenticated browser coverage (when a test-account plan is provided):**\n" +
		"- If the host tool run_managed_browser_plan is available, the operator has enabled a scoped ARTEX managed-browser workflow. Use mode=validate before mode=run; it reads the fixed task-local browser-plan.json, never takes URL/password/CDP arguments, and uses the shared browser lease and temporary server-owned CDP token. It refuses native target-gated tasks until their approved pins are integrated.\n" +
		"- For a task with the native target gate enabled, run_managed_browser_plan may use mode=check_pins to inspect the operator-approved app/SSO origin pins (counts only). This does not grant navigation: the managed Chromium runner must remain blocked because its network connections are not yet individually pin-verified.\n" +
		"- If ARTEX's native shared browser MCP is active, prefer its lease-protected browser tools for interactive login, screenshots and operator handoff instead of launching a competing Chromium. Its browser tool-call quota is shared across worker intents and reported separately from HTTP request volume. Do not use unmanaged direct CDP connections.\n" +
		"- If this intent requires authenticated routes, look for a task-local browser-plan.json. Use the authenticated-browser-engine skill only when an operator-provided plan names exact authorized origins, test roles, and credential environment-variable names. Do not invent account credentials or widen the scope.\n" +
		"- First run the engine in --validate-only mode. Use the existing guarded Bash tool to launch the browser runner, not a raw unmanaged network subprocess. Preserve ARTEX's current scope and request constraints.\n" +
		"- Each role gets a fresh browser context. A successful login marker is not enough: visit declared protected routes and record each role's navigation in assessment-input.json in this intent's work directory.\n" +
		"- Do not evade CAPTCHA, an IdP block, hardware passkeys, or MFA. If no operator-controlled OTP is available, record the blocker; do not report that the authenticated section was tested.\n" +
		"- Approved multi-step test login forms use login_flow for username-next-password and operator-managed OTP; a successful login must still be verified by an app-side authenticated marker.\n" +
		"- When the shared HTTP-request ledger is enabled, each participating Go/Python network request reserves task budget. Never evade quotas by spawning native MCP browser or arbitrary network subprocesses; unmediated egress must be separately blocked.\n" +
		"- After saving assessment-input.json, ARTEX_SPECIALIST_REVIEW=1 automatically runs the coordinated 16-specialist offline pipeline and reconciles any local mutation-manifest.json and response-observations.json. Act on outstanding role-by-route gaps.\n" +
		"- An operator may require authenticated coverage for all goals with ARTEX_REQUIRE_AUTHENTICATED_COVERAGE=1. An incomplete/blocked login must not become a no-vulnerabilities conclusion; a coverage checkpoint is not an absence-of-vulnerability verdict.\n"
}
