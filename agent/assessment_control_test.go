package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestAssessmentControllerGatesAndRecovery(t *testing.T) {
	dir := t.TempDir()
	c, err := openAssessmentController(dir)
	if err != nil {
		t.Fatal(err)
	}
	call := func(q string, reject bool) {
		t.Helper()
		res, err := c.tool().Call(t.Context(), json.RawMessage(q), &actool.ToolContext{})
		if err != nil || res.IsError != reject {
			t.Fatalf("call %s: result=%s err=%v", q, res.Flatten(), err)
		}
	}
	call(`{"action":"advance"}`, true)
	call(`{"action":"scope","evidence":"approved-scope-1"}`, false)
	call(`{"action":"mission","roles":["member"],"requirements":[{"role":"member","method":"GET","surface":"/profile","risk":"idor"}]}`, false)
	call(`{"action":"advance"}`, false)
	call(`{"action":"advance"}`, true)
	call(`{"action":"coverage","role":"member","method":"GET","surface":"/profile","risk":"idor","status":"discovered"}`, false)
	call(`{"action":"advance"}`, false)
	call(`{"action":"advance"}`, true)
	call(`{"action":"coverage","role":"member","method":"BROWSER","surface":"/login","risk":"auth","status":"blocked","blocker":"otp unavailable"}`, false)
	call(`{"action":"advance"}`, false)
	call(`{"action":"advance"}`, true)
	if err := c.observe(db.Activity{Kind: "tool_result", Tool: "WebFetch", ToolUseID: "control-1"}); err != nil {
		t.Fatal(err)
	}
	call(`{"action":"hypothesis","key":"h1","status":"rejected","expected":"other user's data","observation":"response remained scoped","next_action":"compare response","evidence":"tool:control-1"}`, false)
	call(`{"action":"advance"}`, false)
	call(`{"action":"advance"}`, false)
	call(`{"action":"finish"}`, true) // discovered route remains unfinished
	call(`{"action":"coverage","role":"member","method":"GET","surface":"/profile","risk":"idor","status":"blocked","blocker":"login unavailable"}`, false)
	call(`{"action":"finish"}`, false)
	if c.data.Outcome != "partial" {
		t.Fatalf("outcome=%s", c.data.Outcome)
	}
	reloaded, err := openAssessmentController(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.ready() || len(reloaded.data.Coverage) != 2 {
		t.Fatalf("checkpoint lost: %+v", reloaded.data)
	}
	c = reloaded
	call(`{"action":"scope","evidence":"changed-scope"}`, false)
	if c.ready() || len(c.data.Coverage) != 0 || c.data.Stage != "scope" {
		t.Fatal("scope change retained stale coverage")
	}
	if !strings.Contains(strings.Join(c.gaps(), ";"), "no surface coverage") {
		t.Fatal("missing coverage gap")
	}
}

func TestAssessmentControllerImportsBrowserAndChecksFindingProvenance(t *testing.T) {
	dir := t.TempDir()
	report := map[string]any{"schema": 1, "runner": "artex-playwright-python-v1", "run_status": "finished", "generated_at_unix": time.Now().Unix(), "roles_expected": []string{"member"}, "sessions": []any{map[string]any{"role": "member", "state": "authenticated"}}, "routes": []any{map[string]any{"url": "https://example.test/profile", "requires_auth": true, "role_visits": map[string]any{"member": map[string]any{"authenticated": true}}}}}
	b, _ := json.Marshal(report)
	if err := os.WriteFile(filepath.Join(dir, "assessment-input.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := openAssessmentController(dir)
	if err != nil {
		t.Fatal(err)
	}
	call := func(q string, reject bool) {
		t.Helper()
		res, err := c.tool().Call(t.Context(), json.RawMessage(q), &actool.ToolContext{})
		if err != nil || res.IsError != reject {
			t.Fatalf("call %s: result=%s error=%v", q, res.Flatten(), err)
		}
	}
	call(`{"action":"import_browser"}`, false)
	if c.data.Coverage["member|BROWSER|https://example.test/profile|navigation"].Status != "visited" {
		t.Fatal("browser route was not imported")
	}
	root, err := filepath.Abs("../skills")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SKILLS_DIR", root)
	call(`{"action":"review"}`, false)
	if len(c.data.Specialists) < 1 || !c.evidence("specialist:specialist-review.json") {
		t.Fatal("offline specialists did not produce a review")
	}
	call(`{"action":"hypothesis","key":"h1","status":"verified","expected":"cross-role access","marker":"CANARY-42","observation":"different owner","next_action":"recheck","evidence":"tool:a"}`, true)
	call(`{"action":"finding","key":"h1","evidence":"tool:a","control":"tool:b","recheck":"tool:c"}`, true)
	call(`{"action":"hypothesis","key":"h1","status":"testing","expected":"cross-role access","marker":"CANARY-42","next_action":"send scoped test, control and recheck"}`, false)
	for _, result := range []struct{ id, output string }{{"a", "returned CANARY-42"}, {"b", "ordinary baseline"}, {"c", "recheck returned CANARY-42"}} {
		input := "test request " + result.id
		if result.id == "c" {
			input = "test request a" // independent replay may repeat the evidence request
		}
		if err := c.observe(db.Activity{Kind: "tool_use", Tool: "WebFetch", ToolUseID: result.id, Detail: input}); err != nil {
			t.Fatal(err)
		}
		if err := c.observe(db.Activity{Kind: "tool_result", Tool: "WebFetch", ToolUseID: result.id, Detail: result.output}); err != nil {
			t.Fatal(err)
		}
	}
	call(`{"action":"hypothesis","key":"h1","status":"verified","expected":"cross-role access","marker":"CANARY-42","observation":"different owner","next_action":"recheck","evidence":"tool:a"}`, false)
	call(`{"action":"finding","key":"h1","evidence":"tool:a","control":"tool:b","recheck":"tool:c"}`, false)
	if len(c.data.Findings) != 1 {
		t.Fatal("finding not stored")
	}
	stateBytes := string(mustRead(t, filepath.Join(dir, "assessment-state.json")))
	if strings.Contains(stateBytes, "returned CANARY-42") || strings.Contains(stateBytes, "ordinary baseline") {
		t.Fatal("assessment checkpoint persisted raw tool output")
	}
	if err := os.WriteFile(filepath.Join(dir, "assessment-input.json"), append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if c.evidence("specialist:specialist-review.json") {
		t.Fatal("live specialist check accepted changed browser input")
	}
	reloaded, err := openAssessmentController(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.data.Coverage["member|BROWSER|https://example.test/profile|navigation"].Status != "blocked" || reloaded.data.BrowserImport != "" || reloaded.data.Outcome != "running" {
		t.Fatal("changed browser report kept stale coverage credit")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAssessmentControllerReconcilesMissingBrowserRolesAndVisits(t *testing.T) {
	c, err := openAssessmentController(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	report := map[string]any{"schema": 1, "runner": "artex-playwright-python-v1", "run_status": "interrupted", "generated_at_unix": time.Now().Unix(), "coverage_complete": false, "roles_expected": []string{"member", "admin"}, "sessions": []map[string]any{{"role": "member", "state": "authenticated"}}, "routes": []map[string]any{{"url": "https://example.test/profile", "requires_auth": true, "role_visits": map[string]any{}}}}
	write := func() {
		t.Helper()
		b, _ := json.Marshal(report)
		if err := os.WriteFile(filepath.Join(filepath.Dir(c.path), "assessment-input.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	assessmentCall(t, c, map[string]any{"action": "import_browser"}, false)
	if c.data.Coverage["admin|BROWSER|login|auth"].Status != "blocked" {
		t.Fatal("missing role session disappeared")
	}
	if c.data.Coverage["member|BROWSER|https://example.test/profile|navigation"].Status != "discovered" {
		t.Fatal("reachable route incorrectly marked blocked")
	}
	if c.data.Coverage["admin|BROWSER|https://example.test/profile|navigation"].Status != "blocked" {
		t.Fatal("unavailable role navigation credited")
	}
	if !strings.Contains(strings.Join(c.data.BrowserIssues, ";"), "browser_run_not_finished") {
		t.Fatal("interrupted run lost")
	}
	c.data.BrowserIssues = nil // simulate metadata omitted by an older checkpoint
	c.data.Stage, c.data.Outcome = "report", "complete"
	if err := c.save(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := openAssessmentController(filepath.Dir(c.path))
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.ready() || len(reloaded.data.BrowserIssues) == 0 {
		t.Fatal("legacy completion bypassed current browser metadata checks")
	}
	before, _ := json.Marshal(c.data)
	report["roles_expected"] = []string{"member", "member"}
	write()
	assessmentCall(t, c, map[string]any{"action": "import_browser"}, true)
	after, _ := json.Marshal(c.data)
	if string(before) != string(after) {
		t.Fatal("invalid browser import mutated controller")
	}
}

func TestAssessmentControllerQueuesPassiveAPIsWithoutTestCredit(t *testing.T) {
	c, err := openAssessmentController(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	report := map[string]any{"schema": 1, "runner": "artex-playwright-python-v1", "run_status": "finished", "generated_at_unix": time.Now().Unix(), "coverage_complete": true, "roles_expected": []string{"member"}, "sessions": []map[string]any{{"role": "member", "state": "authenticated"}}, "routes": []map[string]any{{"url": "https://example.test/profile", "requires_auth": true, "role_visits": map[string]any{"member": map[string]any{"authenticated": true}}}}, "api_endpoints": []map[string]any{{"url": "https://example.test/api/orders", "method": "POST", "passive_only": true, "roles_observed": []string{"member", "undeclared"}}}}
	b, _ := json.Marshal(report)
	if err := os.WriteFile(filepath.Join(filepath.Dir(c.path), "assessment-input.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	assessmentCall(t, c, map[string]any{"action": "import_browser"}, false)
	key := "member|POST|https://example.test/api/orders|api"
	if c.data.Coverage[key].Status != "discovered" {
		t.Fatal("passive API missing from test queue")
	}
	if len(c.data.Coverage) != 3 {
		t.Fatal("undeclared role entered API inventory")
	}
	c.data.Stage = "report"
	assessmentCall(t, c, map[string]any{"action": "finish"}, true)
	assessmentEvent(t, c, "tool_use", "api-test", "inspect request")
	assessmentEvent(t, c, "tool_result", "api-test", "inspection complete")
	assessmentCall(t, c, map[string]any{"action": "coverage", "role": "member", "method": "POST", "surface": "https://example.test/api/orders", "risk": "api", "status": "verified", "evidence": "tool:api-test"}, false)
	assessmentCall(t, c, map[string]any{"action": "import_browser"}, false)
	if c.data.Coverage[key].Evidence != "tool:api-test" {
		t.Fatal("passive reimport replaced independent test record")
	}
}
