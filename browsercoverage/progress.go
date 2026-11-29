package browsercoverage

// ProgressStageAllowed validates public status labels without reflecting page
// content, selectors, cookies or exception messages into planner/UI output.
func ProgressStageAllowed(stage string) bool {
	switch stage {
	case "run_started", "role_started", "session_restored", "login_verified",
		"session_expired", "session_reauth_started", "session_reauthenticated",
		"role_blocked", "route_visited", "role_completed", "run_finished", "run_interrupted":
		return true
	default:
		return false
	}
}
