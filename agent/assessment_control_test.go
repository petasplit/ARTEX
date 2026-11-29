package agent

import (
	"encoding/json"
	"strings"
	"testing"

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
	call(`{"action":"advance"}`, false)
	call(`{"action":"advance"}`, true)
	call(`{"action":"coverage","role":"member","method":"GET","surface":"/profile","risk":"idor","status":"discovered"}`, false)
	call(`{"action":"advance"}`, false)
	call(`{"action":"advance"}`, true)
	call(`{"action":"coverage","role":"member","method":"BROWSER","surface":"/login","risk":"auth","status":"blocked","blocker":"otp unavailable"}`, false)
	call(`{"action":"advance"}`, false)
	call(`{"action":"advance"}`, true)
	call(`{"action":"hypothesis","key":"h1","status":"rejected","expected":"other user's data","observation":"response remained scoped","next_action":"compare response","evidence":"control-1"}`, false)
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
