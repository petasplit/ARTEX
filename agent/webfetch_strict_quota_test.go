package agent

import (
	"context"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestStrictQuotaDisablesSDKNativeSearchNotGovernedWebFetch(t *testing.T) {
	t.Setenv("ARTEX_NETWORK_QUOTA_STRICT", "")
	if !strictQuotaAllowsNativeSearch() {
		t.Fatal("default mode unexpectedly disabled SDK search")
	}
	t.Setenv("ARTEX_NETWORK_QUOTA_STRICT", "1")
	if strictQuotaAllowsNativeSearch() {
		t.Fatal("strict quota must disable SDK search outside ToolResolve")
	}
	tools := withWebFetch(context.Background(), nil, "", "")
	if len(tools) != 1 || tools[0].Name() != "WebFetch" ||
		!IsQuotaGovernedWebFetch(tools[0]) {
		t.Fatal("quota-governed WebFetch incorrectly suppressed in strict mode")
	}
	decorated := DecorateTool(tools[0], "database schema override", nil)
	if !IsQuotaGovernedWebFetch(decorated) {
		t.Fatal("approved transport identity lost through ARTEX schema decorator")
	}
	bogus := actool.NewWebFetch(actool.WebFetchConfig{})
	if IsQuotaGovernedWebFetch(bogus) || IsQuotaGovernedWebFetch(DecorateTool(bogus, "fake", nil)) {
		t.Fatal("SDK WebFetch without ARTEX quota could spoof approved transport")
	}
}
