package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func assessmentCall(t *testing.T, c *assessmentController, q map[string]any, reject bool) {
	t.Helper()
	b, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.tool().Call(t.Context(), b, &actool.ToolContext{})
	if err != nil || r.IsError != reject {
		t.Fatalf("request=%s result=%s err=%v", b, r.Flatten(), err)
	}
}

func assessmentHypothesis(status, marker string) map[string]any {
	return map[string]any{"action": "hypothesis", "key": "h", "status": status, "marker": marker, "expected": "canary present in scoped response", "next_action": "compare independent control", "observation": "response inspected", "evidence": "tool:test"}
}

func assessmentEvent(t *testing.T, c *assessmentController, kind, id, detail string) {
	t.Helper()
	if err := c.observe(db.Activity{Kind: kind, Tool: "WebFetch", ToolUseID: id, Detail: detail}); err != nil {
		t.Fatal(err)
	}
}

func assessmentFindingCall() map[string]any {
	return map[string]any{"action": "finding", "key": "h", "evidence": "tool:test", "control": "tool:control", "recheck": "tool:recheck"}
}

func assessmentFixture(t *testing.T) *assessmentController {
	t.Helper()
	c, err := openAssessmentController(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	assessmentCall(t, c, assessmentHypothesis("testing", "CANARY-42"), false)
	for _, r := range []struct{ id, input, output string }{
		{"test", "test-input", "response CANARY-42"},
		{"control", "control-input", "ordinary response"},
		{"recheck", "test-input", "response CANARY-42"},
	} {
		assessmentEvent(t, c, "tool_use", r.id, r.input)
		assessmentEvent(t, c, "tool_result", r.id, r.output)
	}
	assessmentCall(t, c, assessmentHypothesis("verified", "CANARY-42"), false)
	return c
}

func TestAssessmentIntegrityUnknownControls(t *testing.T) {
	for _, scenario := range []string{"before-registration", "empty", "oversized", "missing-call", "started-before-registration", "duplicate-result"} {
		t.Run(scenario, func(t *testing.T) {
			c := assessmentFixture(t)
			// A fresh contract requires fresh calls for every signal.
			q := assessmentHypothesis("testing", "NEW-CANARY")
			if scenario == "before-registration" || scenario == "duplicate-result" {
				assessmentEvent(t, c, "tool_use", "control2", "negative request")
				assessmentEvent(t, c, "tool_result", "control2", "normal response")
			}
			if scenario == "started-before-registration" {
				assessmentEvent(t, c, "tool_use", "control2", "negative request")
			}
			assessmentCall(t, c, q, false)
			if scenario != "before-registration" && scenario != "duplicate-result" && scenario != "missing-call" && scenario != "started-before-registration" {
				assessmentEvent(t, c, "tool_use", "control2", "negative request")
			}
			output := "normal response"
			if scenario == "empty" {
				output = ""
			}
			if scenario == "oversized" {
				output = strings.Repeat("x", 1<<20) + "NEW-CANARY"
			}
			if scenario != "before-registration" {
				assessmentEvent(t, c, "tool_result", "control2", output)
			}
			for _, id := range []string{"test2", "recheck2"} {
				assessmentEvent(t, c, "tool_use", id, "new test request")
				assessmentEvent(t, c, "tool_result", id, "response NEW-CANARY")
			}
			q = assessmentHypothesis("verified", "NEW-CANARY")
			q["evidence"] = "tool:test2"
			assessmentCall(t, c, q, false)
			assessmentCall(t, c, map[string]any{"action": "finding", "key": "h", "evidence": "tool:test2", "control": "tool:control2", "recheck": "tool:recheck2"}, true)
			q = assessmentHypothesis("rejected", "NEW-CANARY")
			q["evidence"] = "tool:control2"
			assessmentCall(t, c, q, true)
		})
	}
}

func TestAssessmentIntegrityFailedCommandsRollback(t *testing.T) {
	c := assessmentFixture(t)
	assessmentCall(t, c, assessmentFindingCall(), false)
	before, _ := json.Marshal(c.data)
	// This would clear the old marker's signal map before later validation failed.
	assessmentCall(t, c, assessmentHypothesis("verified", "DIFFERENT-MARKER"), true)
	after, _ := json.Marshal(c.data)
	if string(before) != string(after) {
		t.Fatal("rejected command mutated state")
	}
	assessmentCall(t, c, assessmentFindingCall(), false)
	before, _ = json.Marshal(c.data)
	disk := mustRead(t, c.path)
	// A directory at the temporary path deterministically simulates save failure.
	if err := os.Mkdir(c.path+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	assessmentCall(t, c, map[string]any{"action": "scope", "evidence": "new-scope"}, true)
	after, _ = json.Marshal(c.data)
	if string(before) != string(after) || string(disk) != string(mustRead(t, c.path)) {
		t.Fatal("save failure changed plan")
	}
	if err := c.observe(db.Activity{Kind: "tool_use", Tool: "WebFetch", ToolUseID: "unsaved", Detail: "request"}); err == nil {
		t.Fatal("expected write failure")
	}
	if _, exists := c.data.InputDigest["unsaved"]; exists {
		t.Fatal("unsaved event retained")
	}
}

func TestAssessmentIntegrityFindingLifecycle(t *testing.T) {
	c := assessmentFixture(t)
	assessmentCall(t, c, assessmentFindingCall(), false)
	q := assessmentHypothesis("testing", "CHANGED-CANARY")
	assessmentCall(t, c, q, false)
	if len(c.data.Findings) != 0 {
		t.Fatal("changed hypothesis retained finding")
	}
	// Redelivering the old result must not rescore it under a different contract.
	assessmentEvent(t, c, "tool_result", "test", "CHANGED-CANARY")
	q["status"] = "verified"
	assessmentCall(t, c, q, true)

	c = assessmentFixture(t)
	c.data.InputDigest["recheck"] = c.data.InputDigest["control"]
	assessmentCall(t, c, assessmentFindingCall(), true)

	c = assessmentFixture(t)
	assessmentCall(t, c, assessmentFindingCall(), false)
	c.data.SignalVersion = 0
	if err := c.save(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := openAssessmentController(filepath.Dir(c.path))
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.data.Findings) != 0 || !strings.Contains(strings.Join(reloaded.gaps(), ";"), "unreported verified hypothesis") {
		t.Fatal("legacy evidence retained completion credit")
	}
}

func TestAssessmentIntegrityReopensCompletedWork(t *testing.T) {
	c := assessmentFixture(t)
	assessmentCall(t, c, assessmentFindingCall(), false)
	assessmentCall(t, c, map[string]any{"action": "scope", "evidence": "approved-scope"}, false)
	assessmentCall(t, c, map[string]any{"action": "mission", "roles": []string{"member"}, "requirements": []assessmentRequirement{{Role: "member", Method: "GET", Surface: "/profile", Risk: "auth"}}}, false)
	assessmentCall(t, c, map[string]any{"action": "coverage", "role": "member", "method": "GET", "surface": "/profile", "risk": "auth", "status": "verified", "evidence": "tool:test"}, false)
	// This test exercises report lifecycle rather than replaying stage transitions.
	c.data.Stage = "report"
	assessmentCall(t, c, map[string]any{"action": "finish"}, false)
	if !c.ready() {
		t.Fatal("complete report not ready")
	}
	assessmentCall(t, c, map[string]any{"action": "coverage", "role": "member", "method": "GET", "surface": "/new", "risk": "navigation", "status": "discovered"}, false)
	if c.ready() || c.data.Outcome != "running" {
		t.Fatal("new work kept completion status")
	}
	assessmentCall(t, c, map[string]any{"action": "finish"}, true)
}

func TestAssessmentIntegrityRecoveryPaginationAndStaleDependencies(t *testing.T) {
	c := assessmentFixture(t)
	for i := 0; i < 150; i++ {
		c.data.Coverage[fmt.Sprintf("route-%03d", i)] = assessmentItem{Status: "blocked", Blocker: "test session unavailable"}
	}
	seen := map[string]bool{}
	offset := 0
	for {
		q, _ := json.Marshal(map[string]any{"action": "resume", "category": "coverage", "offset": offset, "limit": 60})
		r, err := c.tool().Call(t.Context(), q, &actool.ToolContext{})
		if err != nil || r.IsError {
			t.Fatalf("resume failed: %v %s", err, r.Flatten())
		}
		var page struct {
			Total int                    `json:"total"`
			Next  *int                   `json:"next_offset"`
			Items []assessmentResumeItem `json:"items"`
		}
		if err := json.Unmarshal([]byte(r.Flatten()), &page); err != nil {
			t.Fatal(err)
		}
		if page.Total != 150 {
			t.Fatalf("total=%d", page.Total)
		}
		for _, item := range page.Items {
			if seen[item.Key] {
				t.Fatal("duplicate queue entry")
			}
			seen[item.Key] = true
		}
		if page.Next == nil {
			break
		}
		offset = *page.Next
	}
	if len(seen) != 150 {
		t.Fatal("queue lost work beyond first page")
	}
	c.data.Coverage["stale-route"] = assessmentItem{Status: "visited", Evidence: "browser:assessment-input.json"}
	c.data.Specialists["reviewer"] = assessmentItem{Status: "completed", Evidence: "specialist:specialist-review.json"}
	stale := 0
	for _, item := range c.resumeQueue() {
		if item.Status == "stale" {
			stale++
		}
	}
	if stale != 2 {
		t.Fatal("stale evidence missing from recovery queue")
	}
}
