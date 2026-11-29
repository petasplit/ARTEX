package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func quotaTestTool(name string, called *int) actool.CoreTool {
	return wrTool(name, "test-only tool", objSchema(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			(*called)++
			return actool.Text("executed"), nil
		})
}

func TestStrictQuotaRefusesUnmeteredToolsWithoutExecution(t *testing.T) {
	t.Setenv("ARTEX_NETWORK_QUOTA_STRICT", "1")
	t.Setenv("ARTEX_NETWORK_QUOTA_DB", filepath.Join(t.TempDir(), "quota.sqlite"))
	t.Setenv("ARTEX_NETWORK_QUOTA_LIMIT", "3")
	called := 0
	input := []actool.CoreTool{
		quotaTestTool("Bash", &called),
		quotaTestTool("shell_open", &called),
		quotaTestTool("mcp__scanner__run", &called),
		quotaTestTool("web_search", &called),
		quotaTestTool("ExecuteExtraTool", &called),
		quotaTestTool("WebFetch", &called), // fake name cannot spoof governed transport
		quotaTestTool("run_managed_browser_plan", &called), // name alone cannot grant browser network access
		quotaTestTool("Read", &called),
	}
	got := strictQuotaWrapTools(input, nil)
	for i, tool := range got {
		result, err := tool.Call(context.Background(), json.RawMessage("{}"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if i < len(got)-1 && !result.IsError {
			t.Fatalf("unaccounted tool %q executed under strict quota", tool.Name())
		}
		if i == len(got)-1 && result.IsError {
			t.Fatal("offline Read must remain available")
		}
	}
	if called != 1 {
		t.Fatalf("unmetered tool executed %d times; want only the safe local Read", called)
	}
}

func TestStrictQuotaMalformedConfigFailsClosed(t *testing.T) {
	t.Setenv("ARTEX_NETWORK_QUOTA_STRICT", "1")
	t.Setenv("ARTEX_NETWORK_QUOTA_DB", "")
	t.Setenv("ARTEX_NETWORK_QUOTA_LIMIT", "3")
	called := 0
	got := strictQuotaWrapTools([]actool.CoreTool{quotaTestTool("Read", &called)}, nil)
	result, err := got[0].Call(context.Background(), json.RawMessage("{}"), nil)
	if err != nil || !result.IsError || called != 0 {
		t.Fatal("malformed strict budget must fail closed")
	}
}

type quotaIdentityRecorder struct{}

func (quotaIdentityRecorder) InsertToolUsage(*db.ToolUsage) error { return nil }

func TestStrictQuotaOnlyTrustsCompiledManagedBrowserThroughWrappers(t *testing.T) {
	t.Setenv("ARTEX_NETWORK_QUOTA_STRICT", "1")
	t.Setenv("ARTEX_NETWORK_QUOTA_DB", filepath.Join(t.TempDir(), "quota.sqlite"))
	t.Setenv("ARTEX_NETWORK_QUOTA_LIMIT", "4")
	authentic := (&Server{}).toolRunManagedBrowserPlan()
	decorated := agent.DecorateTool(authentic, "operator-authorized browser", nil)
	metered := meterTool(decorated, quotaIdentityRecorder{}, authentic.Name(), "worker", agent.RunInfo{})
	if !trustedQuotaManagedBrowser(authentic) ||
		!trustedQuotaManagedBrowser(decorated) ||
		!trustedQuotaManagedBrowser(metered) {
		t.Fatal("compiled managed browser identity lost through ARTEX wrappers")
	}
	counter := 0
	spoof := quotaTestTool("run_managed_browser_plan", &counter)
	if trustedQuotaManagedBrowser(spoof) {
		t.Fatal("spoofed browser implementation was trusted")
	}
	selected := strictQuotaWrapTools([]actool.CoreTool{spoof, metered}, nil)
	if _, ok := selected[0].(strictQuotaBlockedTool); !ok {
		t.Fatal("spoofed managed browser escaped strict quota")
	}
	if _, ok := selected[1].(strictQuotaBlockedTool); ok {
		t.Fatal("genuine managed browser was incorrectly denied")
	}
}

func TestStrictQuotaOffDoesNotChangeBaseToolIdentity(t *testing.T) {
	t.Setenv("ARTEX_NETWORK_QUOTA_STRICT", "")
	called := 0
	tool := quotaTestTool("Bash", &called)
	out := strictQuotaWrapTools([]actool.CoreTool{tool}, nil)
	if len(out) != 1 || out[0].Name() != "Bash" {
		t.Fatal("disabled strict quota unexpectedly changed tool selection")
	}
	result, err := out[0].Call(context.Background(), json.RawMessage("{}"), nil)
	if err != nil || result.IsError || called != 1 {
		t.Fatal("disabled strict quota did not preserve tool execution")
	}
}
