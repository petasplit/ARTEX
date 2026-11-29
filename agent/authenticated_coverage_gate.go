package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/browsercoverage"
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

type browserCheckpoint = browsercoverage.Checkpoint

func browserCheckpointComplete(c browserCheckpoint) error {
	return c.Complete(time.Now())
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
