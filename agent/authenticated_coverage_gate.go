package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Explicit authenticated-route-coverage goals require a *separate browser
// coverage checkpoint*. This is a necessary condition, not evidence that a
// vulnerability was or was not found. Existing prove_goal provenance/traffic
// checks still apply after this gate passes.
func explicitAuthenticatedCoverageGoal(payload json.RawMessage) bool {
	var p struct {
		Text string `json:"text"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return false
	}
	goal := strings.ToLower(strings.Join(strings.Fields(p.Text), " "))
	if !strings.Contains(goal, "authenticated") {
		return false
	}
	return strings.Contains(goal, "coverage") ||
		(strings.Contains(goal, "all ") && strings.Contains(goal, "routes")) ||
		strings.Contains(goal, "complete authenticated assessment") ||
		strings.Contains(goal, "100%")
}

type browserCheckpoint struct {
	Schema           int      `json:"schema"`
	Runner           string   `json:"runner"`
	RunStatus        string   `json:"run_status"`
	GeneratedAtUnix  int64    `json:"generated_at_unix"`
	CoverageComplete bool     `json:"coverage_complete"`
	RolesExpected    []string `json:"roles_expected"`
	Sessions         []struct {
		Role  string `json:"role"`
		State string `json:"state"`
	} `json:"sessions"`
	Routes []struct {
		URL          string `json:"url"`
		RequiresAuth bool   `json:"requires_auth"`
		RoleVisits   map[string]struct {
			Authenticated bool `json:"authenticated"`
		} `json:"role_visits"`
	} `json:"routes"`
	Gaps []json.RawMessage `json:"gaps"`
}

// browserCheckpointComplete does not trust a bare completion boolean. It
// recomputes the declared role x protected route matrix from the local record.
func browserCheckpointComplete(c browserCheckpoint) error {
	if c.Schema != 1 || c.Runner != "artex-playwright-python-v1" {
		return errors.New("browser checkpoint missing or unsupported")
	}
	if c.RunStatus != "finished" {
		return errors.New("browser checkpoint was interrupted or not finished")
	}
	if !c.CoverageComplete || len(c.Gaps) != 0 {
		return errors.New("browser coverage has outstanding gaps")
	}
	now := time.Now().Unix()
	// A route/role matrix from an old authenticated session is not a current
	// completion checkpoint. The browser runner timestamps each report.
	if c.GeneratedAtUnix < now-86400 || c.GeneratedAtUnix > now+300 {
		return errors.New("browser coverage checkpoint is missing or stale")
	}
	if len(c.RolesExpected) < 1 || len(c.RolesExpected) > 6 {
		return errors.New("browser checkpoint has no bounded declared role set")
	}
	sessions := map[string]bool{}
	for _, s := range c.Sessions {
		if s.State == "authenticated" {
			sessions[s.Role] = true
		}
	}
	protected := 0
	if len(c.Routes) == 0 {
		return errors.New("browser route inventory is empty")
	}
	for _, route := range c.Routes {
		if route.URL == "" {
			return errors.New("browser route without address")
		}
		if route.RequiresAuth {
			protected++
		}
		for _, role := range c.RolesExpected {
			if !sessions[role] || !route.RoleVisits[role].Authenticated {
				return fmt.Errorf("browser route coverage missing for role %s", role)
			}
		}
	}
	if protected == 0 {
		return errors.New("no declared protected browser routes were assessed")
	}
	for _, role := range c.RolesExpected {
		if !sessions[role] {
			return fmt.Errorf("authenticated browser session missing for role %s", role)
		}
	}
	return nil
}

func authenticatedCoverageGoalGate(workBase string, taskID int64, payload json.RawMessage) error {
	// Operators may require verified authenticated route coverage for every
	// goal in a dedicated assessment task, preventing premature closures that
	// never reached the declared test-account area.
	if !explicitAuthenticatedCoverageGoal(payload) &&
		os.Getenv("ARTEX_REQUIRE_AUTHENTICATED_COVERAGE") != "1" {
		return nil
	}
	if workBase == "" || taskID <= 0 {
		return errors.New("authenticated coverage goal needs a task-local browser checkpoint")
	}
	root := filepath.Join(workBase, "tasks", strconv.FormatInt(taskID, 10))
	dirs, err := os.ReadDir(root)
	if err != nil {
		return errors.New("no authenticated browser coverage evidence available")
	}
	var newestID int64
	var newestPath string
	for _, d := range dirs {
		if !d.IsDir() || !strings.HasPrefix(d.Name(), "i") {
			continue
		}
		id, err := strconv.ParseInt(strings.TrimPrefix(d.Name(), "i"), 10, 64)
		if err != nil || id <= 0 {
			continue
		}
		file := filepath.Join(root, d.Name(), "assessment-input.json")
		if id > newestID && regularBoundedFile(file, 4<<20) {
			newestID, newestPath = id, file
		}
	}
	if newestPath == "" {
		return errors.New("authenticated browser checkpoint not present")
	}
	b, err := os.ReadFile(newestPath)
	if err != nil {
		return errors.New("authenticated browser checkpoint unreadable")
	}
	var c browserCheckpoint
	if err := json.Unmarshal(b, &c); err != nil {
		return errors.New("authenticated browser checkpoint malformed")
	}
	return browserCheckpointComplete(c)
}
