package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExplicitAuthenticatedCoverageGoal(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"Complete authenticated coverage of all routes", true},
		{"Test all authenticated routes", true},
		{"Perform unauthenticated recon", false},
		{"Find an authentication vulnerability", false},
		{"Find a P1 in the customer dashboard", false},
	} {
		raw, _ := json.Marshal(map[string]any{"text": tc.text})
		if got := explicitAuthenticatedCoverageGoal(raw); got != tc.want {
			t.Errorf("goal=%q got %v want %v", tc.text, got, tc.want)
		}
	}
}

func TestBrowserCheckpointComplete(t *testing.T) {
	c := browserCheckpoint{
		Schema: 1, Runner: "artex-playwright-python-v1",
		RunStatus:        "finished",
		GeneratedAtUnix:  time.Now().Unix(),
		CoverageComplete: true, RolesExpected: []string{"member"},
	}
	if err := browserCheckpointComplete(c); err == nil {
		t.Fatal("should refuse no authenticated evidence")
	}
	c.Sessions = []struct {
		Role  string `json:"role"`
		State string `json:"state"`
	}{{Role: "member", State: "authenticated"}}
	c.Routes = []struct {
		URL          string `json:"url"`
		RequiresAuth bool   `json:"requires_auth"`
		RoleVisits   map[string]struct {
			Authenticated bool `json:"authenticated"`
		} `json:"role_visits"`
	}{{
		URL: "https://lab.example.test/settings", RequiresAuth: true,
		RoleVisits: map[string]struct {
			Authenticated bool `json:"authenticated"`
		}{"member": {Authenticated: true}},
	}}
	if err := browserCheckpointComplete(c); err != nil {
		t.Fatal(err)
	}
	c.RunStatus = "interrupted"
	if err := browserCheckpointComplete(c); err == nil {
		t.Fatal("interrupted assessment must never satisfy a coverage goal")
	}
	c.RunStatus = "finished"
	c.GeneratedAtUnix = time.Now().Unix() - 90000
	if err := browserCheckpointComplete(c); err == nil {
		t.Fatal("stale authentication evidence must not close a goal")
	}
	c.GeneratedAtUnix = time.Now().Unix()
	c.Routes[0].RoleVisits["member"] = struct {
		Authenticated bool `json:"authenticated"`
	}{Authenticated: false}
	if err := browserCheckpointComplete(c); err == nil {
		t.Fatal("refuse unvisited protected routes")
	}
}

func TestAuthenticatedCoverageGoalGate(t *testing.T) {
	base := t.TempDir()
	goal, _ := json.Marshal(map[string]string{"text": "Complete authenticated coverage"})
	if err := authenticatedCoverageGoalGate(base, 22, goal); err == nil {
		t.Fatal("expected missing browser checkpoint")
	}
	d := specialistIntentDir(base, 22, 4)
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	report := map[string]any{
		"schema":            1,
		"runner":            "artex-playwright-python-v1",
		"run_status":        "finished",
		"generated_at_unix": time.Now().Unix(),
		"coverage_complete": true,
		"roles_expected":    []string{"member"},
		"sessions":          []map[string]any{{"role": "member", "state": "authenticated"}},
		"routes": []map[string]any{{
			"url":           "https://lab.example.test/settings",
			"requires_auth": true,
			"role_visits":   map[string]any{"member": map[string]any{"authenticated": true}},
		}},
		"gaps": []string{},
	}
	bytes, _ := json.Marshal(report)
	if err := os.WriteFile(filepath.Join(d, "assessment-input.json"), bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := authenticatedCoverageGoalGate(base, 22, goal); err != nil {
		t.Fatal(err)
	}
	unrelated, _ := json.Marshal(map[string]string{"text": "Find a specific vulnerability"})
	if err := authenticatedCoverageGoalGate(base, 22, unrelated); err != nil {
		t.Fatal(err)
	}
}

func TestOptInMandatoryAuthenticatedCoverageBlocksPrematureGoalClosure(t *testing.T) {
	goal, _ := json.Marshal(map[string]string{"text": "Find a specific vulnerability"})
	base := t.TempDir()
	t.Setenv("ARTEX_REQUIRE_AUTHENTICATED_COVERAGE", "")
	if err := authenticatedCoverageGoalGate(base, 74, goal); err != nil {
		t.Fatal("default generic goal should not implicitly mandate browser coverage", err)
	}
	t.Setenv("ARTEX_REQUIRE_AUTHENTICATED_COVERAGE", "1")
	if err := authenticatedCoverageGoalGate(base, 74, goal); err == nil {
		t.Fatal("strict authenticated mode closed a generic goal without any login coverage")
	}
}
