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

func fullHistoryFixture(t *testing.T) *assessmentController {
	t.Helper()
	c := assessmentFixture(t)
	assessmentCall(t, c, assessmentFindingCall(), false)
	for i := 0; len(c.data.Observed) < assessmentHistoryLimit; i++ {
		id := fmt.Sprintf("old-%04d", i)
		c.data.Observed[id] = "WebFetch"
		c.data.ObservedDigest[id] = "output-fingerprint"
		c.data.InputDigest[id] = "input-fingerprint"
		c.data.ObservedOrder = append(c.data.ObservedOrder, id)
	}
	c.normalizeHistory()
	return c
}

func TestAssessmentHistoryRotatesWithoutLosingReferencedEvidence(t *testing.T) {
	c := fullHistoryFixture(t)
	assessmentEvent(t, c, "tool_use", "new-call", "new request")
	assessmentEvent(t, c, "tool_result", "new-call", "new result")
	if len(c.data.HistoryOrder) != assessmentHistoryLimit || c.data.HistoryEvictions != 1 {
		t.Fatalf("unexpected history rotation: %+v", c.historySummary())
	}
	if c.evidence("tool:old-0000") || !c.evidence("tool:new-call") {
		t.Fatal("oldest unreferenced entry was not replaced")
	}
	if err := c.findingError("h", c.data.Findings["h"]); err != nil {
		t.Fatalf("referenced finding lost evidence: %v", err)
	}
	res, err := c.tool().Call(t.Context(), json.RawMessage(`{"action":"evidence","key":"h"}`), &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("evidence lookup failed: %v %s", err, res.Flatten())
	}
	for _, ref := range []string{"tool:test", "tool:control", "tool:recheck"} {
		if !strings.Contains(res.Flatten(), `"ref":"`+ref+`"`) {
			t.Fatalf("old pinned reference missing from lookup: %s", ref)
		}
	}
	assessmentCall(t, c, assessmentHypothesis("testing", "CHANGED-CANARY"), false)
	assessmentEvent(t, c, "tool_use", "old-0000", "replayed old request")
	assessmentEvent(t, c, "tool_result", "old-0000", "CHANGED-CANARY")
	if c.evidence("tool:old-0000") || c.data.HypothesisSignal["h"]["old-0000"] {
		t.Fatal("evicted event replay was rescored")
	}
	reloaded, err := openAssessmentController(filepath.Dir(c.path))
	if err != nil {
		t.Fatal(err)
	}
	assessmentEvent(t, reloaded, "tool_use", "old-0000", "replayed after restart")
	if _, ok := reloaded.data.InputDigest["old-0000"]; ok {
		t.Fatal("restart forgot seen ID tombstone")
	}
}

func TestAssessmentHistoryProtectsPendingCallsAndFailedSaveRollback(t *testing.T) {
	c := fullHistoryFixture(t)
	assessmentEvent(t, c, "tool_use", "pending", "still running")
	assessmentEvent(t, c, "tool_use", "another", "another request")
	assessmentEvent(t, c, "tool_result", "another", "another result")
	if _, ok := c.data.PendingSignals["pending"]; !ok {
		t.Fatal("in-flight call was evicted")
	}
	before, _ := json.Marshal(c.data)
	if err := os.Mkdir(c.path+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.observe(db.Activity{Kind: "tool_use", Tool: "WebFetch", ToolUseID: "unsaved", Detail: "unsaved input"}); err == nil {
		t.Fatal("expected save failure")
	}
	after, _ := json.Marshal(c.data)
	if string(before) != string(after) {
		t.Fatal("failed save kept eviction or admission changes")
	}
}

func TestAssessmentHistoryCapacityIsAnExplicitPartialOutcome(t *testing.T) {
	c := fullHistoryFixture(t)
	for _, id := range c.data.HistoryOrder {
		key := "anonymous|GET|/" + id + "|navigation"
		c.data.Coverage[key] = assessmentItem{Role: "anonymous", Method: "GET", Surface: "/" + id, Risk: "navigation", Status: "verified", Evidence: "tool:" + id}
	}
	c.data.Scope = "approved-history-scope"
	assessmentCall(t, c, missionCall([]string{"anonymous"}, assessmentRequirement{Role: "anonymous", Method: "GET", Surface: "/test", Risk: "navigation"}), false)
	assessmentEvent(t, c, "tool_use", "over-capacity", "request")
	assessmentEvent(t, c, "tool_result", "over-capacity", "result")
	if c.data.HistoryDropped != 1 || c.data.HistoryEvictions != 0 {
		t.Fatalf("capacity failure hidden: %+v", c.historySummary())
	}
	if c.evidence("tool:over-capacity") {
		t.Fatal("uncaptured result received evidence credit")
	}
	if !strings.Contains(strings.Join(c.gaps(), ";"), "evidence history gap") {
		t.Fatal("capacity missing from gaps")
	}
	c.data.Stage = "report"
	assessmentCall(t, c, map[string]any{"action": "finish"}, false)
	if c.data.Outcome != "partial" {
		t.Fatal("dropped history marked complete")
	}
	assessmentCall(t, c, map[string]any{"action": "scope", "evidence": "different-approved-scope"}, false)
	if c.data.HistoryDropped != 0 || len(c.data.SeenToolIDs) != 0 || len(c.data.HistoryOrder) != 0 {
		t.Fatal("scope reset kept unrelated history")
	}
}

func TestAssessmentHistorySeenLimitAndLegacyMigration(t *testing.T) {
	c := assessmentFixture(t)
	c.data.SeenToolIDs = map[string]bool{}
	for i := 0; i < assessmentSeenLimit; i++ {
		c.data.SeenToolIDs[fmt.Sprintf("seen-%d", i)] = true
	}
	assessmentEvent(t, c, "tool_use", "at-seen-limit", "request")
	if c.data.HistoryDropped != 1 {
		t.Fatal("seen-ID capacity not reported")
	}
	c = assessmentFixture(t)
	c.data.SeenToolIDs = nil
	c.data.HistoryOrder = nil
	if err := c.save(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := openAssessmentController(filepath.Dir(c.path))
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.data.HistoryOrder) != 3 || !reloaded.data.SeenToolIDs[assessmentToolIDHash("test")] {
		t.Fatal("legacy history not migrated")
	}
}

func TestAssessmentHistoryFailedCallsDoNotPermanentlyFillCapacity(t *testing.T) {
	c, err := openAssessmentController(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < assessmentHistoryLimit; i++ {
		c.data.InputDigest[fmt.Sprintf("failed-%04d", i)] = "request-hash"
	}
	c.normalizeHistory()
	assessmentEvent(t, c, "tool_use", "recovered", "new request")
	assessmentEvent(t, c, "tool_result", "recovered", "successful result")
	if c.data.HistoryEvictions != 1 || !c.evidence("tool:recovered") {
		t.Fatal("failed calls permanently exhausted history")
	}
	if _, exists := c.data.InputDigest["failed-0000"]; exists {
		t.Fatal("old failed input not rotated")
	}
}

func TestAssessmentHistoryWriteFailureBlocksCurrentRunCompletion(t *testing.T) {
	c := missionFixture(t)
	r := assessmentRequirement{Role: "anonymous", Method: "GET", Surface: "/health", Risk: "navigation"}
	assessmentCall(t, c, missionCall([]string{"anonymous"}, r), false)
	missionCoverage(t, c, r, "verified")
	assessmentCall(t, c, map[string]any{"action": "finish"}, false)
	if !c.ready() {
		t.Fatal("fixture did not complete")
	}
	if err := os.Mkdir(c.path+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.observe(db.Activity{Kind: "tool_use", Tool: "WebFetch", ToolUseID: "cannot-save", Detail: "request"}); err == nil {
		t.Fatal("expected persistence failure")
	}
	if c.ready() || !c.recordingFailed {
		t.Fatal("failed recording retained completion credit")
	}
	assessmentCall(t, c, map[string]any{"action": "finish"}, true)
}
