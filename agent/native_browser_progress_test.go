package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOfflineNativeBrowserSummary(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "tasks", "9")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	progress := map[string]any{
		"schema": 1, "runner": "artex-native-mcp-v1",
		"calls": 3, "denied": 2, "limit": 3,
		"last_state": "quota_blocked", "last_action": "none",
		"cookies": "PRIVATE_COOKIE_DO_NOT_SHOW",
	}
	body, _ := json.Marshal(progress)
	if err := os.WriteFile(filepath.Join(dir, "native-browser-progress.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	got := offlineNativeBrowserSummary(root, 9, newDataEnvelope())
	if !strings.Contains(got, "native_mcp_tool_calls=3") ||
		!strings.Contains(got, "budget is exhausted") {
		t.Fatalf("planner missing native browser budget hint: %s", got)
	}
	if strings.Contains(got, "PRIVATE_COOKIE_DO_NOT_SHOW") {
		t.Fatal("unsanitized native progress leaked to planner")
	}
	if got := offlineNativeBrowserSummary(root, 10, newDataEnvelope()); got != "" {
		t.Fatal("must not read another task's native progress")
	}
}

func TestOfflineNativeBrowserUnknownStatusIgnored(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "tasks", "1")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"schema":1,"runner":"artex-native-mcp-v1","calls":0,"denied":0,"limit":0,"last_state":"DROP TABLE","last_action":"none"}`)
	if err := os.WriteFile(filepath.Join(dir, "native-browser-progress.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := offlineNativeBrowserSummary(root, 1, newDataEnvelope()); got != "" {
		t.Fatal("invalid native status should be ignored")
	}
}
