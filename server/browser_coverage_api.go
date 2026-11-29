package server

// Authenticated, read-only summary of the optional Playwright browser skill.
// Only typed status, counts and bounded stage names leave the server: raw
// cookies, OTPs, URLs, page bodies, browser state and HAR files never do.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/browsercoverage"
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
	if id, err := strconv.ParseInt(taskID, 10, 64); err != nil || id <= 0 || strconv.FormatInt(id, 10) != taskID {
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
	type candidate struct {
		id   int64
		name string
	}
	var candidates []candidate
	for _, d := range entries {
		if !d.IsDir() || !strings.HasPrefix(d.Name(), "i") {
			continue
		}
		id, err := strconv.ParseInt(strings.TrimPrefix(d.Name(), "i"), 10, 64)
		if err != nil || id < 1 || "i"+strconv.FormatInt(id, 10) != d.Name() {
			continue
		}
		candidates = append(candidates, candidate{id, d.Name()})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].id > candidates[j].id })
	if len(candidates) > maxIntents {
		candidates = candidates[:maxIntents]
	}
	for _, d := range candidates {
		id := d.id
		base := filepath.Join(root, d.name)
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
		var assessment browsercoverage.Checkpoint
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
			summary := assessment.Analyze(time.Now())
			row.ExpectedRoles = summary.ExpectedRoles
			row.AuthenticatedRoles = summary.AuthenticatedRoles
			row.OutstandingGaps = summary.OutstandingGaps
			row.Fresh = summary.Fresh
			row.CoverageComplete = summary.Complete
			row.RoutesDiscovered = summary.RoutesDiscovered
			row.RoutesVisited = summary.RoutesVisited
			if assessment.RequestBudget.Used >= 0 && assessment.RequestBudget.Used <= 10000000 && row.Requests == 0 {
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
