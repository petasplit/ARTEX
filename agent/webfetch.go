package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/networkquota"
	actool "github.com/Autumn-27/norma/tool"
)

// strictQuotaAllowsNativeSearch is false while the operator requires
// complete metering. Norma's SDK WebSearch tool is constructed *after*
// ARTEX's ToolResolve hook and is not covered by its tool-call filter or
// shared SQLite HTTP-request ledger.
func strictQuotaAllowsNativeSearch() bool {
	return strings.TrimSpace(os.Getenv("ARTEX_NETWORK_QUOTA_STRICT")) != "1"
}

// withWebFetch returns tools plus the WebFetch tool of an agent session. Every
// agent kind builds WebFetch here, one tool per run, so that its configuration
// can depend on the run: every redirect hop goes through the target gate
// (intercept.RedirectCheck), and every connection through the pinned dialer
// (intercept.PinnedDialer), on the client that uses proxy and on the direct
// retry client alike. ctx is the context of the run: when it carries a target
// scope the dialer never connects without one, and when that scope's gate is
// on the direct retry is turned off for the run, since it would leave without
// the proxy. The tool is added after the session's own tools, where agentcore
// adds it, so the tool list keeps its order. caCert is the recording proxy's
// CA, trusted to verify the HTTPS it re-signs. Each call goes through the shared
// egress governor (see governedFetch). tools is not modified.
func withWebFetch(ctx context.Context, tools []actool.CoreTool, proxy, caCert string) []actool.CoreTool {
	scope, scoped := intercept.TargetScopeFromContext(ctx)
	gated := scoped && scope.Enabled != nil && scope.Enabled()
	_, _, quotaEnabled, quotaErr := networkquota.Config()
	// Norma can retry a failed proxy request outside the recording proxy.
	// That retry is not individually metered by the WebFetch tool wrapper.
	// Disable the fallback while shared request quotas are configured.
	noDirectRetry := gated || quotaEnabled || quotaErr != nil
	webFetch := actool.NewWebFetch(actool.WebFetchConfig{Proxy: proxy, CACert: caCert, CheckRedirect: webFetchRedirectQuota,
		DialContext: intercept.PinnedDialer("WebFetch", scoped), DisableDirectRetry: noDirectRetry})
	return append(tools[:len(tools):len(tools)], governedFetch{webFetch})
}

// Norma's WebFetch HTTP client performs redirects inside its single tool call.
// The wrapper in governedFetch charges the initial request; charge EACH
// subsequently approved redirect hop here. Never charge a blocked hop or
// mistake a tool invocation for an accurate per-request count.
func webFetchRedirectQuota(req *http.Request, via []*http.Request) error {
	if err := intercept.RedirectCheck("WebFetch")(req, via); err != nil {
		return err
	}
	if len(via) == 0 {
		return nil
	}
	scope, _ := intercept.TargetScopeFromContext(req.Context())
	id, _ := strconv.ParseInt(scope.TaskID, 10, 64)
	return networkquota.Reserve(req.Context(), id)
}

// egressGovernor resolves the governor of a WebFetch call, once per call so a
// changed noise profile applies to the next call; a test may pin it.
var egressGovernor = egress.Current

// governedFetch runs each WebFetch call as one send under the egress governor
// (off by default; then the call runs unchanged). Under a noise profile it
// paces the call by the rate, jitter and concurrency of the URL's host, and
// nothing else: WebFetch calls are neither coalesced nor cached, since each
// tool carries its own proxy and redirect and dial gate (see egress.Do).
// Norma owns the HTTP client, so redirect hops are not paced separately and a
// 429/503 is not retried.
type governedFetch struct {
	actool.CoreTool
}

// IsQuotaGovernedWebFetch identifies the ARTEX-owned WebFetch wrapper. A
// third-party MCP/custom tool named "WebFetch" is not a trusted transport and
// must not be admitted under strict task-level quota mode by name alone.
func IsQuotaGovernedWebFetch(tool actool.CoreTool) bool {
	for depth := 0; depth < 4 && tool != nil; depth++ {
		switch wrapped := tool.(type) {
		case governedFetch:
			return true
		case *overriddenTool:
			// ARTEX's DB schema/description decorator wraps the original
			// transport without changing its network behavior.
			tool = wrapped.CoreTool
		default:
			return false
		}
	}
	return false
}

func (f governedFetch) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(input, &in) != nil {
		return f.CoreTool.Call(ctx, input, tc)
	}
	u, err := url.Parse(in.URL)
	if err != nil || u.Host == "" {
		return f.CoreTool.Call(ctx, input, tc) // the tool reports the bad URL
	}
	return egress.Do(egressGovernor(), ctx, u, func() (actool.Result, error) {
		return f.CoreTool.Call(ctx, input, tc)
	})
}
