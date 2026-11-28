package agent

// The planner sees the bounded native shared-browser MCP tool budget across
// intents. It is status only: not a report of HTTP requests, not proof that a
// route was visited or an application is free of vulnerabilities.
import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

func offlineNativeBrowserSummary(root string, taskID int64, env dataEnvelope) string {
	if taskID <= 0 {
		return ""
	}
	file := filepath.Join(root, "tasks", strconv.FormatInt(taskID, 10), "native-browser-progress.json")
	if !regularBoundedFile(file, 16<<10) {
		return ""
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	var progress struct {
		Schema      int    `json:"schema"`
		Runner      string `json:"runner"`
		Calls       int    `json:"calls"`
		Denied      int    `json:"denied"`
		Limit       int    `json:"limit"`
		LastAction  string `json:"last_action"`
		LastState   string `json:"last_state"`
	}
	if json.Unmarshal(data, &progress) != nil || progress.Schema != 1 ||
		progress.Runner != "artex-native-mcp-v1" ||
		progress.Calls < 0 || progress.Calls > 10000000 ||
		progress.Denied < 0 || progress.Denied > 10000000 ||
		progress.Limit < 0 || progress.Limit > 100000 {
		return ""
	}
	switch progress.LastState {
	case "allowed", "gate_blocked", "quota_blocked":
	default:
		return ""
	}
	switch progress.LastAction {
	case "read", "navigate", "interact", "none":
	default:
		return ""
	}
	line := fmt.Sprintf("native_mcp_tool_calls=%d denied=%d limit=%d last_state=%s last_action=%s",
		progress.Calls, progress.Denied, progress.Limit, progress.LastState, progress.LastAction)
	notice := "This is a per-task browser MCP tool-call budget, not an HTTP request count."
	if progress.Limit > 0 && progress.Calls >= progress.Limit {
		notice += " The configured browser tool-call budget is exhausted; do not dispatch repeated browser-only intents."
	}
	return "\n\n[Native shared-browser progress: untrusted status, not finding evidence]\n" +
		env.wrap("native_browser_progress", line) + "\n" + notice
}
