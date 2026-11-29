package agent

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/networkquota"
	actool "github.com/Autumn-27/norma/tool"
)

func TestWebFetchRedirectUsesOneQuotaPerHTTPHop(t *testing.T) {
	t.Setenv("ARTEX_NETWORK_QUOTA_DB", filepath.Join(t.TempDir(), "quota.sqlite"))
	t.Setenv("ARTEX_NETWORK_QUOTA_LIMIT", "2")
	original := egressGovernor
	egressGovernor = func() *egress.Governor { return egress.New(egress.Profile{Name: "off"}) }
	t.Cleanup(func() { egressGovernor = original })
	pair := newRedirectPair(t)
	ctx := intercept.WithTargetScope(t.Context(), intercept.TargetScope{TaskID: "42"})
	tools := withWebFetch(ctx, nil, "", "")
	if len(tools) != 1 {
		t.Fatal("WebFetch not registered")
	}
	result, err := tools[0].Call(ctx, json.RawMessage(fetchInputJSON(pair.start)), &actool.ToolContext{})
	if err != nil || result.IsError {
		t.Fatalf("first WebFetch should use two quota units for two successful hops: %v, %s", err, result.Flatten())
	}
	if used, err := networkquota.Used(ctx, 42); err != nil || used != 2 {
		t.Fatalf("first redirect fetch should reserve 2 HTTP attempts, got %d err=%v", used, err)
	}
	if pair.startHits.Load() != 1 || pair.finalHits.Load() != 1 {
		t.Fatalf("first redirect not followed: start=%d final=%d", pair.startHits.Load(), pair.finalHits.Load())
	}
	_, err = egress.Do(egressGovernor(), ctx, nil, func() (int, error) { return 1, nil })
	if !errors.Is(err, networkquota.ErrLimit) {
		t.Fatalf("exhausted budget should reject a new WebFetch attempt: %v", err)
	}
}

func TestWebFetchRedirectStopsWhenOnlyFirstHopIsBudgeted(t *testing.T) {
	t.Setenv("ARTEX_NETWORK_QUOTA_DB", filepath.Join(t.TempDir(), "quota.sqlite"))
	t.Setenv("ARTEX_NETWORK_QUOTA_LIMIT", "1")
	original := egressGovernor
	egressGovernor = func() *egress.Governor { return egress.New(egress.Profile{Name: "off"}) }
	t.Cleanup(func() { egressGovernor = original })
	pair := newRedirectPair(t)
	ctx := intercept.WithTargetScope(t.Context(), intercept.TargetScope{TaskID: "43"})
	tools := withWebFetch(ctx, nil, "", "")
	res, err := tools[0].Call(ctx, json.RawMessage(fetchInputJSON(pair.start)), &actool.ToolContext{})
	if err == nil && !res.IsError {
		t.Fatal("single-unit quota must deny the redirect hop")
	}
	if pair.startHits.Load() != 1 || pair.finalHits.Load() != 0 {
		t.Fatalf("quota did not stop redirect: start=%d final=%d", pair.startHits.Load(), pair.finalHits.Load())
	}
	if used, err := networkquota.Used(ctx, 43); err != nil || used != 1 {
		t.Fatalf("redirect should leave a one-unit quota intact: used=%d err=%v", used, err)
	}
}

func TestWebFetchSharedQuotaNeverRetriesOutsideConfiguredProxy(t *testing.T) {
	t.Setenv("ARTEX_NETWORK_QUOTA_DB", filepath.Join(t.TempDir(), "quota.sqlite"))
	t.Setenv("ARTEX_NETWORK_QUOTA_LIMIT", "2")
	original := egressGovernor
	egressGovernor = func() *egress.Governor { return egress.New(egress.Profile{Name: "off"}) }
	t.Cleanup(func() { egressGovernor = original })
	pair := newRedirectPair(t)
	ctx := intercept.WithTargetScope(t.Context(), intercept.TargetScope{TaskID: "44"})
	_, isError := callWebFetch(t, ctx, "http://127.0.0.1:1", pair.start)
	if !isError {
		t.Fatal("failed proxy must not silently retry over an unmetered direct connection")
	}
	if pair.startHits.Load() != 0 || pair.finalHits.Load() != 0 {
		t.Fatalf("unmetered direct fallback occurred: origin=%d final=%d",
			pair.startHits.Load(), pair.finalHits.Load())
	}
	if used, err := networkquota.Used(ctx, 44); err != nil || used != 1 {
		t.Fatalf("failed proxied attempt should reserve exactly one unit: %d err=%v", used, err)
	}
}
