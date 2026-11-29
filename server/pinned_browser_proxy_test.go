package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

func TestPinnedBrowserProxyNeedsNativeGateAndSharedQuota(t *testing.T) {
	scope := intercept.TargetScope{TaskID: "42", Enabled: func() bool { return true }, Interceptor: intercept.New(nil)}
	if _, err := newPinnedBrowserProxy(scope, []string{"https://lab.example.test"}); err == nil {
		t.Fatal("unconfigured shared quota must fail closed")
	}
	t.Setenv("ARTEX_NETWORK_QUOTA_DB", filepath.Join(t.TempDir(), "quota.sqlite"))
	t.Setenv("ARTEX_NETWORK_QUOTA_LIMIT", "2")
	if _, err := newPinnedBrowserProxy(scope, []string{"https://lab.example.test"}); err != nil {
		t.Fatal("explicit operator quota and active target scope rejected", err)
	}
	scope.Enabled = func() bool { return false }
	if _, err := newPinnedBrowserProxy(scope, []string{"https://lab.example.test"}); err == nil {
		t.Fatal("disabled native target gate was accepted")
	}
}

func TestPinnedBrowserProxyOriginAllowlistAndDefaultPorts(t *testing.T) {
	p := &pinnedBrowserProxy{allowed: map[string]bool{
		"https://lab.example.test":          true,
		"https://api.lab.example.test:8443": true,
		"http://127.0.0.1:8080":             true,
	}}
	for _, input := range []struct{ scheme, authority string }{
		{"https", "lab.example.test:443"},
		{"https", "api.lab.example.test:8443"},
		{"http", "127.0.0.1:8080"},
	} {
		if !p.originAllowed(input.scheme, input.authority) {
			t.Errorf("approved origin refused: %s://%s", input.scheme, input.authority)
		}
	}
	for _, input := range []struct{ scheme, authority string }{
		{"https", "evil.example.test:443"},
		{"https", "lab.example.test.evil.test:443"},
		{"https", "lab.example.test:444"},
		{"http", "127.0.0.1:8090"},
		{"ftp", "lab.example.test:21"},
		{"https", "user@lab.example.test:443"},
	} {
		if p.originAllowed(input.scheme, input.authority) {
			t.Errorf("out-of-scope authority accepted: %s://%s", input.scheme, input.authority)
		}
	}
}

func TestPinnedBrowserProxyRejectsUnknownRequestBeforeDial(t *testing.T) {
	p := &pinnedBrowserProxy{
		scope:   intercept.TargetScope{Enabled: func() bool { return true }},
		allowed: map[string]bool{"http://lab.example.test": true},
	}
	for _, raw := range []string{
		"http://evil.example.test/admin",
		"http://lab.example.test.evil.test/",
		"https://lab.example.test/",
	} {
		r := httptest.NewRequest(http.MethodGet, raw, nil)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("request %s bypassed origin gate, status=%d", raw, w.Code)
		}
	}
	p.scope.Enabled = func() bool { return false }
	r := httptest.NewRequest(http.MethodGet, "http://lab.example.test/", nil)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatal("revoked target gate did not block browser proxy")
	}
}

func TestPinnedBrowserProxyStartOnlyLoopback(t *testing.T) {
	p := &pinnedBrowserProxy{scope: intercept.TargetScope{Enabled: func() bool { return false }}, tunnels: map[net.Conn]bool{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	url, err := p.start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	if !strings.HasPrefix(url, "http://127.0.0.1:") {
		t.Fatal("pinned proxy exposed a non-loopback listener")
	}
}

func TestPinnedBrowserProxyRejectsExcessConcurrentHTTPSTunnels(t *testing.T) {
	p := &pinnedBrowserProxy{
		scope: intercept.TargetScope{Enabled: func() bool { return true }},
		allowed: map[string]bool{"https://lab.example.test": true},
		tunnels: make(map[net.Conn]bool),
		activeTunnels: maxPinnedBrowserTunnels,
	}
	request := httptest.NewRequest(http.MethodConnect,
		"https://lab.example.test:443", nil)
	request.Host = "lab.example.test:443"
	response := httptest.NewRecorder()
	p.ServeHTTP(response, request)
	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("excessive HTTPS CONNECT count allowed: status=%d", response.Code)
	}
	if p.activeTunnels != maxPinnedBrowserTunnels {
		t.Fatal("rejected connection altered active tunnel counter")
	}
	if maxPinnedTunnelLifetime <= 0 || maxPinnedTunnelBytes <= 0 {
		t.Fatal("HTTPS tunnel requires finite lifetime and byte budget")
	}
}
