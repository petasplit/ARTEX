package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadBrowserCoverageSanitized(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "tasks", "55", "i7")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	progress := map[string]any{
		"schema": 1, "state": "running",
		"events": []map[string]any{{
			"stage": "route_visited", "requests": 19,
			"routes_discovered": 4, "routes_visited": 2,
			"secret": "MUST_NOT_LEAK",
		}},
	}
	assessment := map[string]any{
		"schema": 1, "runner": "artex-playwright-python-v1",
		"run_status":        "finished",
		"generated_at_unix": time.Now().Unix(),
		"coverage_complete": false,
		"roles_expected":    []string{"member", "admin"},
		"sessions": []map[string]any{
			{"role": "member", "state": "authenticated"},
			{"role": "admin", "state": "blocked", "blocker": "mfa"},
		},
		"routes": []map[string]any{{"url": "https://private.example/settings?session=secret"}},
		"api_endpoints": []map[string]any{
			{"method": "GET", "url": "https://private.example/api?token=SECRET", "passive_only": true, "cookie": "MUST_NOT_LEAK"},
			{"method": "TRACE", "url": "https://private.example/api", "passive_only": true},
			{"method": "POST", "url": "https://private.example/api", "passive_only": false},
		},
		"gaps":   []map[string]any{{"kind": "route_unvisited", "url": "secret"}},
		"cookie": "MUST_NOT_LEAK",
	}
	for name, payload := range map[string]any{
		"browser-progress.json": progress,
		"assessment-input.json": assessment,
	} {
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := readBrowserCoverage(base, "55")
	if !got.Available || len(got.Intents) != 1 {
		t.Fatalf("missing progress: %+v", got)
	}
	item := got.Intents[0]
	if item.Stage != "route_visited" || item.Requests != 19 ||
		item.AuthenticatedRoles != 1 || item.ExpectedRoles != 2 ||
		item.APIEndpointsObserved != 1 ||
		item.OutstandingGaps != 3 || item.CoverageComplete {
		t.Fatalf("unexpected sanitized view: %+v", item)
	}
	encoded, _ := json.Marshal(got)
	for _, secret := range []string{"MUST_NOT_LEAK", "secret", "private.example"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatal("private data leaked to task view")
		}
	}
}

func TestReadBrowserCoverageRequiresDistinctRolesAndVisits(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "tasks", "81", "i2")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	assessment := map[string]any{
		"schema": 1, "runner": "artex-playwright-python-v1",
		"run_status":        "finished",
		"generated_at_unix": time.Now().Unix(),
		"coverage_complete": true,
		"roles_expected":    []string{"member", "admin"},
		"sessions": []map[string]any{
			{"role": "member", "state": "authenticated"},
			{"role": "member", "state": "authenticated"},
		},
		"routes": []map[string]any{{
			"url":           "https://lab.example.test/settings",
			"requires_auth": true,
			"role_visits": map[string]any{
				"member": map[string]any{"authenticated": true},
			},
		}},
		"gaps": []any{},
	}
	body, _ := json.Marshal(assessment)
	if err := os.WriteFile(filepath.Join(dir, "assessment-input.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	got := readBrowserCoverage(base, "81")
	if !got.Available || got.CompleteIntents != 0 || len(got.Intents) != 1 {
		t.Fatalf("incomplete role matrix credited as complete: %+v", got)
	}
	if got.Intents[0].AuthenticatedRoles != 1 {
		t.Fatalf("duplicate member session inflated role counts: %+v", got.Intents[0])
	}
	assessment["sessions"] = []map[string]any{
		{"role": "member", "state": "authenticated"},
		{"role": "admin", "state": "authenticated"},
	}
	assessment["routes"].([]map[string]any)[0]["role_visits"] = map[string]any{
		"member": map[string]any{"authenticated": true},
		"admin":  map[string]any{"authenticated": true},
	}
	body, _ = json.Marshal(assessment)
	if err := os.WriteFile(filepath.Join(dir, "assessment-input.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readBrowserCoverage(base, "81"); got.CompleteIntents != 1 {
		t.Fatalf("verified role matrix should be complete: %+v", got)
	}
	assessment["run_status"] = "interrupted"
	body, _ = json.Marshal(assessment)
	if err := os.WriteFile(filepath.Join(dir, "assessment-input.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readBrowserCoverage(base, "81"); got.CompleteIntents != 0 {
		t.Fatal("interrupted browser report must never be counted as complete")
	}
}

func TestReadBrowserCoverageNativeMCPSeparateFromHTTP(t *testing.T) {
	t.Setenv("ARTEX_NATIVE_BROWSER_TOOL_LIMIT", "2")
	root := t.TempDir()
	tracker := newNativeBrowserTracker(root)
	if ok, err := tracker.reserve(99, 11, "mcp__browser__browser_snapshot"); err != nil || !ok {
		t.Fatalf("native tool accounting: %v", err)
	}
	got := readBrowserCoverage(root, "99")
	if !got.Available || got.NativeBrowser == nil {
		t.Fatal("native browser activity missing")
	}
	if got.NativeBrowser.Calls != 1 || got.NativeBrowser.Limit != 2 {
		t.Fatalf("unexpected tool-call budget: %+v", got.NativeBrowser)
	}
	if got.TotalRequests != 0 || got.CompleteIntents != 0 {
		t.Fatal("browser MCP calls must not be counted as HTTP requests or complete route visits")
	}
	payload, _ := json.Marshal(got)
	if strings.Contains(string(payload), "mcp__browser__browser_snapshot") {
		t.Fatal("raw tool names should not leak into task API")
	}
}

func TestReadBrowserCoverageNoTaskOrSymlink(t *testing.T) {
	base := t.TempDir()
	if got := readBrowserCoverage(base, "../../etc"); got.Available {
		t.Fatal("invalid task path should fail closed")
	}
	dir := filepath.Join(base, "tasks", "78", "i9")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "secrets.json")
	if err := os.WriteFile(target, []byte("{\"schema\":1}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "assessment-input.json")); err == nil {
		if got := readBrowserCoverage(base, "78"); got.Available {
			t.Fatal("symlinked browser report must be refused")
		}
	}
}

func TestReadBrowserCoverageOrdersNumericIntents(t *testing.T) {
	base := t.TempDir()
	for i := 1; i <= 30; i++ {
		dir := filepath.Join(base, "tasks", "51", fmt.Sprintf("i%d", i))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "browser-progress.json"), []byte(`{"schema":1,"state":"running","events":[{"stage":"run_started"}]}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got := readBrowserCoverage(base, "51")
	if len(got.Intents) != 24 || got.Intents[0].IntentID != 30 || got.Intents[23].IntentID != 7 {
		t.Fatalf("wrong numeric ordering: %+v", got.Intents)
	}
	for _, id := range []string{"0", "-1", "+51", "051", "51/../51"} {
		if readBrowserCoverage(base, id).Available {
			t.Fatalf("noncanonical task accepted: %q", id)
		}
	}
}

func TestReadBrowserCoverageAcceptsOnlyKnownRecoveryStages(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "tasks", "52", "i1")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, stage := range []string{"session_expired", "session_reauth_started", "session_reauthenticated", "SECRET_STAGE"} {
		b, _ := json.Marshal(map[string]any{"schema": 1, "state": "running", "events": []map[string]any{{"stage": stage, "requests": 3}}})
		if err := os.WriteFile(filepath.Join(dir, "browser-progress.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
		got := readBrowserCoverage(root, "52")
		if stage == "SECRET_STAGE" {
			if got.Available {
				t.Fatal("unknown progress stage accepted")
			}
			continue
		}
		if !got.Available || len(got.Intents) != 1 || got.Intents[0].Stage != stage || got.CompleteIntents != 0 {
			t.Fatalf("recovery progress misreported: %+v", got)
		}
	}
}
