package server

// Native target-gate preflight for the operator-approved managed browser plan.
// This is a diagnostic only: Chromium does not use the target pinning dialer,
// so the managed Python runner must remain disabled while the native target
// approval gate is enabled, even if these origin checks all pass.
import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Autumn-27/artex/intercept"
)

type managedBrowserPinSummary struct {
	OriginsChecked  int    `json:"origins_checked"`
	Covered         int    `json:"covered"`
	NeedsApproval   int    `json:"needs_approval"`
	Blocked         int    `json:"blocked"`
	ExecutionReady  bool   `json:"execution_ready"`
	TargetGateState string `json:"target_gate_state"`
}

func managedBrowserDeclaredOrigins(plan managedBrowserPlan) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(plan.AllowedOrigins)+4)
	add := func(raw string) {
		if canonical, ok := exactManagedOrigin(raw); ok && !seen[canonical] {
			seen[canonical] = true
			out = append(out, canonical)
		}
	}
	for _, o := range plan.AllowedOrigins {
		add(o)
	}
	for _, r := range plan.Roles {
		if r.SSO == nil {
			continue
		}
		for _, idp := range r.SSO.AllowedIDPOrigins {
			add(idp)
		}
	}
	return out
}

func checkManagedBrowserPins(ctx context.Context, task *Task, plan managedBrowserPlan) (managedBrowserPinSummary, error) {
	state := managedBrowserPinSummary{
		TargetGateState: "not_enabled",
		ExecutionReady: false,
	}
	if task == nil || !task.targetGate.Load() || task.interceptor == nil {
		return state, errors.New("native_target_approval_gate_not_enabled")
	}
	origins := managedBrowserDeclaredOrigins(plan)
	if len(origins) == 0 || len(origins) > 40 {
		return state, errors.New("invalid_managed_browser_origin_inventory")
	}
	state.TargetGateState = "enabled"
	scope := task.targetScope(0)
	checkCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for _, origin := range origins {
		if checkCtx.Err() != nil {
			return state, errors.New("native_target_pin_preflight_timeout")
		}
		input, err := json.Marshal(map[string]string{"url": origin + "/"})
		if err != nil {
			return state, errors.New("native_target_pin_preflight_invalid")
		}
		missing, result := task.interceptor.CheckTargets(
			checkCtx, scope, "WebFetch", input)
		state.OriginsChecked++
		switch {
		case result.Code != "":
			state.Blocked++
		case len(missing) > 0:
			state.NeedsApproval++
		default:
			state.Covered++
		}
	}
	// Explicitly not a permit to navigate: without a pinned browser dialer,
	// preflight cannot defend against DNS changes between check and connect.
	return state, nil
}

var _ = intercept.TargetGateUnavailable
