package egress

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/networkquota"
)

func TestSharedQuotaWithNoiseOffCountsActualRequests(t *testing.T) {
	db := filepath.Join(t.TempDir(), "quota.sqlite")
	t.Setenv("ARTEX_NETWORK_QUOTA_DB", db)
	t.Setenv("ARTEX_NETWORK_QUOTA_LIMIT", "2")
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	g := New(Profile{Name: "off"})
	transport := g.Transport("test", http.DefaultTransport)
	if transport == http.DefaultTransport {
		t.Fatal("configured task quota requires admission wrapper with noise off")
	}
	client := &http.Client{Transport: transport}
	for i := 0; i < 3; i++ {
		req, err := http.NewRequestWithContext(task("42"), "GET", server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(req)
		if i < 2 {
			if err != nil {
				t.Fatalf("request %d failed: %v", i, err)
			}
			response.Body.Close()
		} else if !errors.Is(err, networkquota.ErrLimit) {
			t.Fatalf("third request must fail against shared quota: %v", err)
		}
	}
	if hits != 2 {
		t.Fatalf("server accepted %d HTTP requests, want exactly 2", hits)
	}
	if used, err := networkquota.Used(context.Background(), 42); err != nil || used != 2 {
		t.Fatalf("task count=%d error=%v", used, err)
	}
}

func TestMalformedSharedQuotaFailsClosedWithNoiseOff(t *testing.T) {
	t.Setenv("ARTEX_NETWORK_QUOTA_DB", "")
	t.Setenv("ARTEX_NETWORK_QUOTA_LIMIT", "2")
	g := New(Profile{Name: "off"})
	transport := g.Transport("test", http.DefaultTransport)
	if transport == http.DefaultTransport {
		t.Fatal("malformed operator quota must not silently return unmetered transport")
	}
	req := httptest.NewRequest(http.MethodGet, "http://lab.example.test", nil)
	req = req.WithContext(task("42"))
	if _, err := transport.RoundTrip(req); !errors.Is(err, networkquota.ErrConfig) {
		t.Fatalf("malformed quota did not fail closed: %v", err)
	}
}
