package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOfflineBrowserProgressSummaries(t *testing.T) {
	root := t.TempDir()
	dir := specialistIntentDir(root, 30, 7)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{
		"schema": 1, "runner": "artex-playwright-python-v1",
		"state":  "running",
		"events": []map[string]any{{
			"role": "member", "stage": "route_visited",
			"requests": 21, "routes_discovered": 6, "routes_visited": 3,
			"password": "SHOULD_NOT_DISPLAY",
		}},
	}
	b, _ := json.Marshal(payload)
	if err := os.WriteFile(filepath.Join(dir, "browser-progress.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	got := offlineBrowserProgressSummaries(root, 30, newDataEnvelope())
	if !strings.Contains(got, "requests=21") || !strings.Contains(got, "route_visited") {
		t.Fatal("browser progress not visible to planner")
	}
	if strings.Contains(got, "SHOULD_NOT_DISPLAY") {
		t.Fatal("unvalidated content leaked into prompt")
	}
}

func TestOfflineBrowserProgressMalformedIgnored(t *testing.T) {
	root := t.TempDir()
	dir := specialistIntentDir(root, 31, 2)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "browser-progress.json"), []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := offlineBrowserProgressSummaries(root, 31, newDataEnvelope()); got != "" {
		t.Fatal("malformed progress should be ignored")
	}
}
