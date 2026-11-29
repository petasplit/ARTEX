package server

import (
	"context"
	"encoding/json"
	"testing"
)

func TestManagedBrowserPinPreflightDeclaresOnlyUniqueApprovedOrigins(t *testing.T) {
	var plan managedBrowserPlan
	if err := json.Unmarshal([]byte(`{
		"allowed_origins": ["https://APP.example.test", "https://app.example.test", "https://api.example.test:8443"],
		"roles": [{"sso": {"allowed_idp_origins": ["https://login.example.test",
			"https://app.example.test"]}}]
	}`), &plan); err != nil {
		t.Fatal(err)
	}
	got := managedBrowserDeclaredOrigins(plan)
	want := []string{"https://app.example.test", "https://api.example.test:8443", "https://login.example.test"}
	if len(got) != len(want) {
		t.Fatalf("unique origins = %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("origin[%d]=%q, want %q", i, got[i], want[i])
		}
	}
}

func TestManagedBrowserPinPreflightRequiresNativeTargetGate(t *testing.T) {
	task := &Task{}
	_, err := checkManagedBrowserPins(context.Background(), task, managedBrowserPlan{})
	if err == nil {
		t.Fatal("preflight must not invent target gate approval when the gate is disabled")
	}
}

func TestManagedBrowserNativePinPreflightNeverEnablesExecution(t *testing.T) {
	fixture := newTargetScopeFixture(t)
	task := fixture.newTask(t)
	task.targetGate.Store(true)
	var plan managedBrowserPlan
	plan.AllowedOrigins = []string{"http://127.0.0.1:19873"}
	got, err := checkManagedBrowserPins(context.Background(), task, plan)
	if err != nil {
		t.Fatal(err)
	}
	if got.OriginsChecked != 1 || got.Covered+got.NeedsApproval+got.Blocked != 1 {
		t.Fatalf("preflight did not inspect exact origin once: %+v", got)
	}
	if got.ExecutionReady || got.TargetGateState != "enabled" {
		t.Fatalf("pin preflight must never allow Chromium navigation: %+v", got)
	}
}
