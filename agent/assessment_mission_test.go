package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func missionFixture(t *testing.T) *assessmentController {
	t.Helper()
	c := assessmentFixture(t)
	assessmentCall(t, c, assessmentFindingCall(), false)
	assessmentCall(t, c, map[string]any{"action": "scope", "evidence": "approved-mission-scope"}, false)
	c.data.Stage = "report"
	return c
}

func missionCall(roles []string, rows ...assessmentRequirement) map[string]any {
	return map[string]any{"action": "mission", "roles": roles, "requirements": rows}
}

func missionCoverage(t *testing.T, c *assessmentController, row assessmentRequirement, status string) {
	t.Helper()
	assessmentCall(t, c, map[string]any{"action": "coverage", "role": row.Role, "method": row.Method, "surface": row.Surface, "risk": row.Risk, "status": status, "evidence": "tool:test", "blocker": "required capability unavailable"}, false)
}

func TestAssessmentMissionRetainsRolesAndRequirements(t *testing.T) {
	c := missionFixture(t)
	r := assessmentRequirement{Role: "member", Method: "GET", Surface: "/profile", Risk: "navigation"}
	assessmentCall(t, c, missionCall([]string{"member", "admin"}, r), false)
	missionCoverage(t, c, assessmentRequirement{Role: "member", Method: "BROWSER", Surface: "/login", Risk: "auth"}, "verified")
	missionCoverage(t, c, r, "visited")
	assessmentCall(t, c, map[string]any{"action": "finish"}, true) // admin was never authenticated
	assessmentCall(t, c, missionCall([]string{"member"}, r), false)
	if len(c.data.Mission.Roles) != 2 {
		t.Fatal("mission update removed a required role")
	}
	missionCoverage(t, c, assessmentRequirement{Role: "admin", Method: "BROWSER", Surface: "/login", Risk: "auth"}, "blocked")
	assessmentCall(t, c, map[string]any{"action": "finish"}, false)
	if c.data.Outcome != "partial" {
		t.Fatal("blocked mission role marked complete")
	}
	r2 := assessmentRequirement{Role: "admin", Method: "POST", Surface: "/api/records", Risk: "authorization"}
	assessmentCall(t, c, missionCall(nil, r2), false)
	if c.ready() || len(c.data.Mission.Requirements) != 2 {
		t.Fatal("new requirement did not reopen assessment")
	}
	assessmentCall(t, c, map[string]any{"action": "finish"}, true)
	missionCoverage(t, c, r2, "blocked")
	assessmentCall(t, c, map[string]any{"action": "finish"}, false)
	reloaded, err := openAssessmentController(filepath.Dir(c.path))
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.ready() || len(reloaded.data.Mission.Requirements) != 2 {
		t.Fatal("mission not retained across restart")
	}
	assessmentCall(t, c, map[string]any{"action": "scope", "evidence": "different-approved-scope"}, false)
	if c.data.Mission != nil {
		t.Fatal("scope change retained previous mission")
	}
}

func TestAssessmentMissionNavigationDoesNotSatisfySecurityTest(t *testing.T) {
	c := missionFixture(t)
	r := assessmentRequirement{Role: "anonymous", Method: "GET", Surface: "/public-api", Risk: "authorization"}
	assessmentCall(t, c, missionCall([]string{"anonymous"}, r), false)
	missionCoverage(t, c, r, "visited")
	assessmentCall(t, c, map[string]any{"action": "finish"}, true)
	missionCoverage(t, c, r, "verified")
	assessmentCall(t, c, map[string]any{"action": "finish"}, false)
	if c.data.Outcome != "complete" {
		t.Fatal("anonymous test unexpectedly requires login")
	}
}

func TestAssessmentMissionSurvivesShrunkenBrowserImport(t *testing.T) {
	c := missionFixture(t)
	r := assessmentRequirement{Role: "admin", Method: "BROWSER", Surface: "https://example.test/admin", Risk: "navigation"}
	q := missionCall([]string{"member", "admin"}, r)
	q["require_browser"] = true
	assessmentCall(t, c, q, false)
	report := map[string]any{"schema": 1, "runner": "artex-playwright-python-v1", "run_status": "finished", "generated_at_unix": time.Now().Unix(), "coverage_complete": true, "roles_expected": []string{"member"}, "sessions": []map[string]any{{"role": "member", "state": "authenticated"}}, "routes": []map[string]any{{"url": "https://example.test/profile", "requires_auth": true, "role_visits": map[string]any{"member": map[string]any{"authenticated": true}}}}}
	b, _ := json.Marshal(report)
	if err := os.WriteFile(filepath.Join(filepath.Dir(c.path), "assessment-input.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	assessmentCall(t, c, map[string]any{"action": "import_browser"}, false)
	assessmentCall(t, c, map[string]any{"action": "finish"}, true)
	if !strings.Contains(strings.Join(c.gaps(), ";"), "unfinished mission requirement: role:admin") {
		t.Fatal("smaller report erased required admin work")
	}
	if len(c.data.Mission.Roles) != 2 || !c.data.Mission.RequireBrowser {
		t.Fatal("browser import mutated mission")
	}
}

func TestAssessmentMissionValidationAndRollback(t *testing.T) {
	c := missionFixture(t)
	r := assessmentRequirement{Role: "anonymous", Method: "GET", Surface: "/health", Risk: "navigation"}
	assessmentCall(t, c, missionCall([]string{"anonymous"}, r), false)
	before, _ := json.Marshal(c.data)
	bad := r
	bad.Role = "undeclared"
	assessmentCall(t, c, missionCall(nil, bad), true)
	after, _ := json.Marshal(c.data)
	if string(before) != string(after) {
		t.Fatal("rejected mission mutated plan")
	}
	if err := os.Mkdir(c.path+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	newrow := r
	newrow.Surface = "/new"
	assessmentCall(t, c, missionCall(nil, newrow), true)
	after, _ = json.Marshal(c.data)
	if string(before) != string(after) {
		t.Fatal("failed mission save changed memory")
	}
	if err := os.Remove(c.path + ".tmp"); err != nil {
		t.Fatal(err)
	}
	c.data.Mission = nil
	c.data.Outcome = "complete"
	if c.ready() {
		t.Fatal("legacy completion without a mission retained credit")
	}
	if err := c.save(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := openAssessmentController(filepath.Dir(c.path))
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.data.Outcome != "running" || reloaded.ready() {
		t.Fatal("restart kept a completed outcome without requirements")
	}
}

func TestAssessmentMissionAuthenticationStageUsesAllRequiredRoles(t *testing.T) {
	c := missionFixture(t)
	r := assessmentRequirement{Role: "member", Method: "GET", Surface: "/profile", Risk: "navigation"}
	assessmentCall(t, c, missionCall([]string{"member", "admin"}, r), false)
	c.data.Stage = "auth"
	missionCoverage(t, c, assessmentRequirement{Role: "member", Method: "BROWSER", Surface: "/login", Risk: "auth"}, "verified")
	assessmentCall(t, c, map[string]any{"action": "advance"}, true)
	missionCoverage(t, c, assessmentRequirement{Role: "admin", Method: "BROWSER", Surface: "/login", Risk: "auth"}, "blocked")
	assessmentCall(t, c, map[string]any{"action": "advance"}, false)
	if c.data.Stage != "test" {
		t.Fatal("blocked role prevented other authorized work")
	}
	c = missionFixture(t)
	r.Role = "anonymous"
	assessmentCall(t, c, missionCall([]string{"anonymous"}, r), false)
	c.data.Stage = "auth"
	assessmentCall(t, c, map[string]any{"action": "advance"}, false)
}
