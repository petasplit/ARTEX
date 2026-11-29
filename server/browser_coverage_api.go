package server

// Authenticated, read-only summary of the optional Playwright browser skill.
// Only typed status, counts and bounded stage names leave the server: raw
// cookies, OTPs, URLs, page bodies, browser state and HAR files never do.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type browserCoverageIntent struct {
	IntentID             int64  `json:"intent_id"`
	Stage                string `json:"stage"`
	State                string `json:"state"`
	Requests             int    `json:"requests"`
	RoutesDiscovered     int    `json:"routes_discovered"`
	RoutesVisited        int    `json:"routes_visited"`
	APIEndpointsObserved int    `json:"api_endpoints_observed"`
	ExpectedRoles        int    `json:"expected_roles"`
	AuthenticatedRoles   int    `json:"authenticated_roles"`
	OutstandingGaps      int    `json:"outstanding_gaps"`
	CoverageComplete     bool   `json:"coverage_complete"`
	Fresh                bool   `json:"fresh"`
}

type browserCoverageResponse struct {
	NativeBrowser   *nativeBrowserProgress  `json:"native_browser,omitempty"`
	TaskID          string                  `json:"task_id"`
	Available       bool                    `json:"available"`
	Intents         []browserCoverageIntent `json:"intents"`
	TotalRequests   int                     `json:"total_requests"`
	OutstandingGaps int                     `json:"outstanding_gaps"`
	CompleteIntents int                     `json:"complete_intents"`
}

// boundedRegularJSON refuses symlinks and oversized files. The browser skill's
// input and saved credentials may be private; callers must select fields only.
func boundedRegularJSON(path string, limit int64, dest any) bool {
	stat, err := os.Lstat(path)
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > limit || stat.Size() < 2 {
		return false
	}
	data, err := os.ReadFile(path)
	return err == nil && json.Unmarshal(data, dest) == nil
}

func browserStageAllowed(stage string) bool {
	switch stage {
	case "run_started", "role_started", "session_restored", "login_verified",
		"role_blocked", "route_visited", "role_completed", "run_finished", "run_interrupted":
		return true
	default:
		return false
	}
}

// readBrowserCoverage is pure file handling and requires a canonical, numeric
// existing task ID to be supplied by the authenticated HTTP handler. Results
// are bounded to 24 intent directories (highest IDs first) and carry no paths.
func readBrowserCoverage(dataDir, taskID string) browserCoverageResponse {
	out := browserCoverageResponse{TaskID: taskID, Intents: []browserCoverageIntent{}}
	if _, err := strconv.ParseInt(taskID, 10, 64); err != nil {
		return out
	}
	root := filepath.Join(dataDir, "tasks", taskID)
	entries, err := os.ReadDir(root)
	if err != nil {
		return out
	}
	// Native Playwright MCP uses ARTEX's server-managed shared Chromium. It
	// writes only task-scoped tool-call counts, not HTTP request counts or
	// authenticated route-coverage claims. Keep those metrics separate.
	var native nativeBrowserProgress
	if boundedRegularJSON(filepath.Join(root, nativeBrowserProgressName), 16<<10, &native) &&
		native.Schema == 1 && native.Runner == "artex-native-mcp-v1" &&
		native.Calls >= 0 && native.Calls <= 10000000 &&
		native.Denied >= 0 && native.Denied <= 10000000 &&
		native.Limit >= 0 && native.Limit <= 100000 &&
		(native.LastState == "allowed" || native.LastState == "gate_blocked" ||
			native.LastState == "quota_blocked") &&
		(native.LastAction == "read" || native.LastAction == "navigate" ||
			native.LastAction == "interact" || native.LastAction == "none") {
		// Suppress unrelated data, even if someone wrote additional JSON fields.
		out.NativeBrowser = &native
		out.Available = true
	}
	const maxIntents = 24
	checked := 0
	// ReadDir is sorted by name; restrict to bounded files and do not traverse
	// symlink directories. Older intents are visible until the cap is reached.
	for i := len(entries) - 1; i >= 0 && checked < maxIntents; i-- {
		d := entries[i]
		if !d.IsDir() || !strings.HasPrefix(d.Name(), "i") {
			continue
		}
		id, err := strconv.ParseInt(strings.TrimPrefix(d.Name(), "i"), 10, 64)
		if err != nil || id < 1 {
			continue
		}
		checked++
		base := filepath.Join(root, d.Name())
		row := browserCoverageIntent{IntentID: id, Stage: "not_started", State: "unknown"}
		var progress struct {
			Schema int    `json:"schema"`
			State  string `json:"state"`
			Events []struct {
				Stage      string `json:"stage"`
				Requests   int    `json:"requests"`
				Discovered int    `json:"routes_discovered"`
				Visited    int    `json:"routes_visited"`
			} `json:"events"`
		}
		hasProgress := boundedRegularJSON(filepath.Join(base, "browser-progress.json"), 64<<10, &progress)
		if hasProgress && progress.Schema == 1 && len(progress.Events) > 0 &&
			len(progress.Events) <= 32 {
			last := progress.Events[len(progress.Events)-1]
			if browserStageAllowed(last.Stage) && (progress.State == "running" || progress.State == "finished" || progress.State == "interrupted") &&
				last.Requests >= 0 && last.Requests <= 100000 &&
				last.Discovered >= 0 && last.Discovered <= 100000 &&
				last.Visited >= 0 && last.Visited <= 100000 {
				row.Stage, row.State = last.Stage, progress.State
				row.Requests, row.RoutesDiscovered, row.RoutesVisited = last.Requests, last.Discovered, last.Visited
			}
		}
		var assessment struct {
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
			APIEndpoints []struct {
				Method      string `json:"method"`
				URL         string `json:"url"`
				PassiveOnly bool   `json:"passive_only"`
			} `json:"api_endpoints"`
			Gaps          []json.RawMessage `json:"gaps"`
			RequestBudget struct {
				Used int `json:"used"`
			} `json:"request_budget"`
		}
		hasAssessment := boundedRegularJSON(filepath.Join(base, "assessment-input.json"), 4<<20, &assessment)
		if hasAssessment && assessment.Schema == 1 &&
			assessment.Runner == "artex-playwright-python-v1" {
			// Passively seen API calls are discovery only, not coverage.
			// Expose counts, never URLs or request data, in the dashboard.
			if len(assessment.APIEndpoints) <= 160 {
				for _, item := range assessment.APIEndpoints {
					if item.URL != "" && item.PassiveOnly &&
						(item.Method == "GET" || item.Method == "POST" ||
							item.Method == "PUT" || item.Method == "PATCH" ||
							item.Method == "DELETE" || item.Method == "HEAD" ||
							item.Method == "OPTIONS") {
						row.APIEndpointsObserved++
					}
				}
			}
			row.ExpectedRoles = len(assessment.RolesExpected)
			expected := map[string]bool{}
			for _, role := range assessment.RolesExpected {
				if role != "" {
					expected[role] = true
				}
			}
			validRoles := row.ExpectedRoles > 0 && row.ExpectedRoles <= 6 &&
				len(expected) == row.ExpectedRoles
			authenticated := map[string]bool{}
			for _, session := range assessment.Sessions {
				if expected[session.Role] && session.State == "authenticated" {
					authenticated[session.Role] = true
				}
			}
			row.AuthenticatedRoles = len(authenticated)
			matrixCovered := len(assessment.Routes) > 0
			protected := 0
			for _, route := range assessment.Routes {
				if route.URL == "" {
					matrixCovered = false
				}
				if route.RequiresAuth {
					protected++
				}
				for role := range expected {
					if !authenticated[role] || !route.RoleVisits[role].Authenticated {
						matrixCovered = false
					}
				}
			}
			row.OutstandingGaps = len(assessment.Gaps)
			if row.OutstandingGaps > 240 {
				row.OutstandingGaps = 240
			}
			now := time.Now().Unix()
			row.Fresh = assessment.GeneratedAtUnix >= now-86400 && assessment.GeneratedAtUnix <= now+300
			// Mirror the native goal gate's route/role matrix checks.
			// This UI remains advisory; real findings need independent proof.
			row.CoverageComplete = row.Fresh && assessment.RunStatus == "finished" &&
				assessment.CoverageComplete && row.OutstandingGaps == 0 &&
				validRoles && protected > 0 &&
				matrixCovered && row.AuthenticatedRoles == row.ExpectedRoles
			if row.RoutesDiscovered == 0 {
				row.RoutesDiscovered = len(assessment.Routes)
			}
			if row.Requests == 0 {
				row.Requests = assessment.RequestBudget.Used
			}
			out.Available = true
		} else if row.Stage != "not_started" {
			out.Available = true
		} else {
			continue
		}
		out.TotalRequests += row.Requests
		out.OutstandingGaps += row.OutstandingGaps
		if row.CoverageComplete {
			out.CompleteIntents++
		}
		out.Intents = append(out.Intents, row)
	}
	return out
}

func (s *Server) taskBrowserCoverage(w http.ResponseWriter, r *http.Request) {
	// The /api mux applies requireAuth. Never read task files without proving
	// membership in the currently accessible task list first.
	task, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	writeJSON(w, 200, readBrowserCoverage(s.m.dir, task.ID))
}
