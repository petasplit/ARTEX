package server

// ARTEX_NETWORK_QUOTA_STRICT is a fail-closed, opt-in tool-level network
// admission boundary. It is NOT a firewall. Unmediated tools are refused
// before execution; the two allowed online transports have explicit quota
// accounting in Go WebFetch and managed Python Playwright. Domain-registered
// ARTEX graph tools operate only on the local database and remain available.
import (
	"context"
	"encoding/json"
	"os"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/networkquota"
	actool "github.com/Autumn-27/norma/tool"
)

type strictQuotaBlockedTool struct{ actool.CoreTool }

func (t strictQuotaBlockedTool) Call(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	return actool.Errorf("strict task HTTP quota forbids this unaccounted tool; use the approved WebFetch or managed-browser workflow"), nil
}

func strictQuotaEnabled() bool {
	return strings.TrimSpace(os.Getenv("ARTEX_NETWORK_QUOTA_STRICT")) == "1"
}

func strictQuotaSafeTool(name string) bool {
	switch name {
	case "WebFetch", "run_managed_browser_plan",
		"Read", "LS", "Glob", "Grep", "TodoRead", "TodoWrite",
		"Skill", "ask_operator", "AskOperator":
		return true
	}
	return false
}

// trustedQuotaWebFetch unwraps only ARTEX-owned usage and schema wrappers.
// It never trusts an arbitrary third-party tool merely because it claims the
// conventional WebFetch tool name.
func trustedQuotaWebFetch(tool actool.CoreTool) bool {
	for depth := 0; depth < 4 && tool != nil; depth++ {
		if agent.IsQuotaGovernedWebFetch(tool) {
			return true
		}
		if metered, ok := tool.(*meteredTool); ok {
			tool = metered.CoreTool
			continue
		}
		return false
	}
	return false
}

func trustedQuotaManagedBrowser(tool actool.CoreTool) bool {
	verified, ok := tool.(interface{ QuotaManagedBrowserIdentity() bool })
	return ok && verified.QuotaManagedBrowserIdentity()
}

func strictQuotaWrapTools(tools []actool.CoreTool, domainReg map[string]actool.CoreTool) []actool.CoreTool {
	if !strictQuotaEnabled() {
		return tools
	}
	_, _, enabled, err := networkquota.Config()
	out := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		name := tool.Name()
		// When operator quota configuration is malformed/missing, do not
		// permit any ostensibly network-aware tool to escape unaccounted.
		allow := err == nil && enabled && strictQuotaSafeTool(name)
		if name == "WebFetch" && !trustedQuotaWebFetch(tool) {
			allow = false // no trusted transport by name alone
		}
		if name == "run_managed_browser_plan" && !trustedQuotaManagedBrowser(tool) {
			allow = false // no worker-defined browser clone by name alone
		}
		if _, isDomain := domainReg[name]; isDomain && err == nil && enabled {
			// Domain registry tools only operate on ARTEX's local asset/
			// exploration graph; custom shell/MCP tool names cannot join it.
			allow = true
		}
		if allow {
			out = append(out, tool)
		} else {
			out = append(out, strictQuotaBlockedTool{CoreTool: tool})
		}
	}
	return out
}
