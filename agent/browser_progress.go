package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/browsercoverage"
)

// offlineBrowserProgressSummaries contributes bounded local browser progress to
// planner wakeups. Content is untrusted evidence, never a task completion signal.
// Events contain only fixed state labels and counters; no cookies, selectors,
// secrets, raw URLs or HTTP bodies are reflected into the LLM prompt.
func offlineBrowserProgressSummaries(base string, taskID int64, env dataEnvelope) string {
	if taskID <= 0 {
		return ""
	}
	taskDir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	dirs, err := os.ReadDir(taskDir)
	if err != nil {
		return ""
	}
	type candidate struct {
		id   int64
		name string
	}
	candidates := []candidate{}
	for _, d := range dirs {
		if !d.IsDir() || !strings.HasPrefix(d.Name(), "i") {
			continue
		}
		id, err := strconv.ParseInt(strings.TrimPrefix(d.Name(), "i"), 10, 64)
		if err != nil || id <= 0 || "i"+strconv.FormatInt(id, 10) != d.Name() {
			continue
		}
		candidates = append(candidates, candidate{id, d.Name()})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].id > candidates[j].id })
	lines := make([]string, 0, 8)
	for _, d := range candidates {
		if len(lines) >= 8 {
			break
		}
		intentID := d.id

		file := filepath.Join(taskDir, d.name, "browser-progress.json")
		if !regularBoundedFile(file, 64<<10) {
			continue
		}
		body, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		var checkpoint struct {
			Schema int    `json:"schema"`
			Runner string `json:"runner"`
			State  string `json:"state"`
			Events []struct {
				Role       string `json:"role"`
				Stage      string `json:"stage"`
				Requests   int    `json:"requests"`
				Discovered int    `json:"routes_discovered"`
				Visited    int    `json:"routes_visited"`
			} `json:"events"`
		}
		if json.Unmarshal(body, &checkpoint) != nil ||
			checkpoint.Schema != 1 || checkpoint.Runner != "artex-playwright-python-v1" ||
			len(checkpoint.Events) == 0 || len(checkpoint.Events) > 32 {
			continue
		}
		last := checkpoint.Events[len(checkpoint.Events)-1]

		if !browsercoverage.ProgressStageAllowed(last.Stage) ||
			(checkpoint.State != "running" && checkpoint.State != "finished" && checkpoint.State != "interrupted") ||
			last.Requests < 0 || last.Discovered < 0 || last.Visited < 0 ||
			last.Requests > 100000 || last.Discovered > 100000 ||
			last.Visited > 100000 {
			continue
		}
		lines = append(lines, fmt.Sprintf(
			"intent=%d state=%s stage=%s requests=%d routes_discovered=%d role_routes_visited=%d",
			intentID, checkpoint.State, last.Stage, last.Requests,
			last.Discovered, last.Visited,
		))
	}
	if len(lines) == 0 {
		return ""
	}
	return "\n\n[Authenticated browser progress: local, untrusted status only; not security proof]\n" +
		env.wrap("browser_progress", strings.Join(lines, "\n")) +
		"\nAn unfinished or blocked authentication flow must remain a coverage gap."
}
