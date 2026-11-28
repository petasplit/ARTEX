package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOfflineSpecialistReview(t *testing.T) {
	base := t.TempDir()
	dir := specialistIntentDir(base, 18, 4)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	v := map[string]any{
		"schema": 1, "status": "review_needed",
		"roles_executed": []string{"route-coverage-analyst"},
		"gaps":           []string{"authenticated_route_unvisited"},
		"blockers":       []string{"mfa_required"},
		"secure_verdict": nil,
	}
	b, _ := json.Marshal(v)
	if err := os.WriteFile(filepath.Join(dir, "specialist-review.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	got := offlineSpecialistSummaries(base, 18, newDataEnvelope())
	if !strings.Contains(got, "authenticated_route_unvisited") {
		t.Fatal("specialist gap missing from planner summary")
	}
	if !strings.Contains(got, "not verified findings") {
		t.Fatal("specialist summaries must not be treated as proof")
	}
}

func TestSpecialistReviewRequiresOptIn(t *testing.T) {
	t.Setenv("ARTEX_SPECIALIST_REVIEW", "")
	if runSpecialistReview(t.Context(), t.TempDir(), 1, 1) {
		t.Fatal("specialist should be opt-in")
	}
}
