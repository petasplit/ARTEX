package agent

// adaptiveTestingGuide is a code-owned testing discipline appended to the
// worker prompt. This adds reasoning constraints without introducing any
// network-capable bypass path or replacing the existing scope/egress guards.
func adaptiveTestingGuide() string {
	return "\n\n**Context-aware mutation protocol (authorized input validation only):**\n" +
		"- Classify the parser layer and field type before testing. For a failed ordinary test, identify the specific hypothesis that failed; do not blindly retry many equivalent strings.\n" +
		"- When useful, consult the adaptive-payload-engine skill to generate a small, reproducible offline canary portfolio with context, transformation chain, expected decoder stages and source digest.\n" +
		"- Execute network checks only through the existing authorized, scoped, rate-limited and recorded tooling. Never assume a nested encoding has the same server-side meaning as a single encoding.\n" +
		"- Establish a clean baseline, a negative control and a repeated candidate observation. Distinguish parser behavior from security impact. An error, an HTTP 403, or a timing difference alone is not exploitation.\n" +
		"- Keep a per-endpoint test ledger: role/session, visited route, request metadata, parameter context, candidate ID, result, control ID and evidence hash. Do not report untested authenticated routes as safe.\n" +
		"- If authentication/SSO/MFA blocks a route, record the blocker and request operator help. Do not present unreachable or unvisited areas as fully assessed.\n" +
		"- Reserve confirmed findings for reproducible impact with independent evidence; avoid re-running unproductive mutation families without a new hypothesis.\n"
}
