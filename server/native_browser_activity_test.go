package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestNativeBrowserToolLimit(t *testing.T) {
	if n, err := nativeBrowserLimit("0"); err != nil || n != 0 {
		t.Fatal("disabled limit rejected")
	}
	for _, s := range []string{"-1", "abc", "100001"} {
		if _, err := nativeBrowserLimit(s); err == nil {
			t.Fatalf("invalid limit accepted: %s", s)
		}
	}
}

func TestNativeBrowserLimitRequiresSharedBrowser(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		config string
		strict bool
	}{
		{"", false},
		{"0", false},
		{"15", true},
		{"garbled", true},
	} {
		t.Run("config_"+tc.config, func(t *testing.T) {
			t.Setenv("ARTEX_NATIVE_BROWSER_TOOL_LIMIT", tc.config)
			if got := newNativeBrowserTracker(root).RequiresSharedBrowser(); got != tc.strict {
				t.Fatalf("config %q requires shared browser=%v; want %v", tc.config, got, tc.strict)
			}
		})
	}
	if (*nativeBrowserTracker)(nil).RequiresSharedBrowser() {
		t.Fatal("nil tracker should not change original browser behavior")
	}
}

func TestNativeQuotaBlocksAliasedPlaywrightClients(t *testing.T) {
	makeMCP := func(name, transport string, args []string) *db.MCPServer {
		raw, _ := json.Marshal(args)
		return &db.MCPServer{Name: name, Transport: transport, Command: "npx", Args: raw}
	}
	seeded := makeMCP("browser", "stdio", []string{"-y", "@playwright/mcp"})
	aliased := makeMCP("sso-helper", "stdio", []string{"-y", "@playwright/mcp"})
	other := makeMCP("analyzer", "stdio", []string{"-y", "static-code-analyzer"})
	t.Setenv("ARTEX_NATIVE_BROWSER_TOOL_LIMIT", "12")
	strict := newNativeBrowserTracker(t.TempDir())
	for _, client := range []*db.MCPServer{seeded, aliased} {
		if !isPlaywrightMCPClient(client) || !denyUnaccountedPlaywrightMCP(client, strict, false) {
			t.Fatalf("unmetered Playwright MCP %q was not blocked", client.Name)
		}
		if denyUnaccountedPlaywrightMCP(client, strict, true) {
			t.Fatal("an attached shared-browser MCP must stay available")
		}
	}
	if denyUnaccountedPlaywrightMCP(other, strict, false) {
		t.Fatal("unrelated MCP was blocked by browser policy")
	}
	t.Setenv("ARTEX_NATIVE_BROWSER_TOOL_LIMIT", "0")
	disabled := newNativeBrowserTracker(t.TempDir())
	if denyUnaccountedPlaywrightMCP(seeded, disabled, false) {
		t.Fatal("no-call-limit default should preserve legacy fallback")
	}
	t.Setenv("ARTEX_NATIVE_BROWSER_TOOL_LIMIT", "invalid")
	invalid := newNativeBrowserTracker(t.TempDir())
	if !denyUnaccountedPlaywrightMCP(seeded, invalid, false) {
		t.Fatal("invalid safety configuration must not silently turn off browser policy")
	}
	if denyUnaccountedPlaywrightMCP(nil, strict, false) {
		t.Fatal("missing MCP configuration is not a Playwright client")
	}
}

type browserCounterFakeTool struct {
	actool.CoreTool
	calls int
}

func (f *browserCounterFakeTool) Name() string {
	return "mcp__browser__browser_snapshot"
}

func (f *browserCounterFakeTool) Call(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
	f.calls++
	return actool.Text("snapshot completed"), nil
}

func TestNativeBrowserCallWrapperActuallyEnforcesCap(t *testing.T) {
	t.Setenv("ARTEX_NATIVE_BROWSER_TOOL_LIMIT", "2")
	tracker := newNativeBrowserTracker(t.TempDir())
	core := &browserCounterFakeTool{}
	b := newSharedBrowser(context.Background(), sharedBrowserConfig{})
	wrapped := &sharedBrowserTool{
		CoreTool: core,
		b:        b,
		holder:   "t7/i11",
		label:    "authorized-browser-test",
		taskID:   7,
		intentID: 11,
		tracker:  tracker,
	}
	for i := 0; i < 3; i++ {
		if _, err := wrapped.Call(context.Background(), json.RawMessage("{}"), nil); err != nil {
			t.Fatalf("browser wrapper unexpected transport error: %v", err)
		}
	}
	if core.calls != 2 {
		t.Fatalf("browser budget wrapper called underlying MCP %d times; expected 2", core.calls)
	}
	state, err := tracker.loadLocked(7)
	if err != nil {
		t.Fatal(err)
	}
	if state.Calls != 2 || state.Denied != 1 || state.LastState != "quota_blocked" {
		t.Fatalf("wrapper budget state wrong: %+v", state)
	}
}

func TestNativeBrowserTrackerPersistsAcrossWorkersAndRestart(t *testing.T) {
	t.Setenv("ARTEX_NATIVE_BROWSER_TOOL_LIMIT", "3")
	base := t.TempDir()
	tracker := newNativeBrowserTracker(base)
	for _, intentID := range []int64{11, 12, 13} {
		ok, err := tracker.reserve(5, intentID, "mcp__browser__browser_navigate")
		if err != nil || !ok {
			t.Fatalf("reserve #%d: %v %v", intentID, ok, err)
		}
	}
	restarted := newNativeBrowserTracker(base)
	ok, err := restarted.reserve(5, 14, "mcp__browser__browser_snapshot")
	if err != nil || ok {
		t.Fatal("browser cap reset by new worker/restart")
	}
	path := filepath.Join(base, "tasks", "5", nativeBrowserProgressName)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state nativeBrowserProgress
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	if state.Calls != 3 || state.Denied != 1 ||
		state.LastState != "quota_blocked" || state.Limit != 3 {
		t.Fatalf("unexpected shared browser quota: %+v", state)
	}
	if strings.Contains(string(data), "http") ||
		strings.Contains(string(data), "browser_navigate") {
		t.Fatal("sensitive URL/tool payload leaked into native progress")
	}
	// A different task has an independent budget.
	ok, err = restarted.reserve(6, 20, "mcp__browser__browser_snapshot")
	if err != nil || !ok {
		t.Fatal("one task's quota must not block another")
	}
}

func TestNativeBrowserQuotaConcurrency(t *testing.T) {
	t.Setenv("ARTEX_NATIVE_BROWSER_TOOL_LIMIT", "20")
	tracker := newNativeBrowserTracker(t.TempDir())
	var wg sync.WaitGroup
	accepted := make(chan bool, 60)
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ok, err := tracker.reserve(50, int64(i+1), "mcp__browser__browser_snapshot")
			if err != nil {
				t.Error(err)
			}
			accepted <- ok
		}(i)
	}
	wg.Wait()
	close(accepted)
	count := 0
	for ok := range accepted {
		if ok {
			count++
		}
	}
	if count != 20 {
		t.Fatalf("concurrent lease accounting allowed %d calls; want 20", count)
	}
}

func TestNativeBrowserTrackerFailClosedOnUnsafeLedger(t *testing.T) {
	t.Setenv("ARTEX_NATIVE_BROWSER_TOOL_LIMIT", "2")
	root := t.TempDir()
	d := filepath.Join(root, "tasks", "8")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "private")
	if err := os.WriteFile(target, []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, nativeBrowserProgressName)
	if err := os.Symlink(target, link); err == nil {
		ok, err := newNativeBrowserTracker(root).reserve(8, 4, "mcp__browser__browser_snapshot")
		if err == nil || ok {
			t.Fatal("symlinked quota ledger must fail closed")
		}
	}
}

func TestNativeBrowserGateBlockedRecordedWithoutQuotaSpend(t *testing.T) {
	t.Setenv("ARTEX_NATIVE_BROWSER_TOOL_LIMIT", "1")
	root := t.TempDir()
	tracker := newNativeBrowserTracker(root)
	tracker.recordGateBlock(2, 7)
	ok, err := tracker.reserve(2, 7, "mcp__browser__browser_snapshot")
	if err != nil || !ok {
		t.Fatal("gate refusal should not consume call budget")
	}
	var state nativeBrowserProgress
	data, _ := os.ReadFile(filepath.Join(root, "tasks", "2", nativeBrowserProgressName))
	if json.Unmarshal(data, &state) != nil || state.Denied != 1 || state.Calls != 1 {
		t.Fatal("blocked-call status was not preserved")
	}
}
