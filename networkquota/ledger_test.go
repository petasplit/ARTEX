package networkquota

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
)

func TestNetworkQuotaSharedAcrossCallersAndTasks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "quota.sqlite")
	t.Setenv(dbEnv, path)
	t.Setenv(limitEnv, "3")
	ctx := context.Background()
	var wg sync.WaitGroup
	results := make(chan error, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- Reserve(ctx, 42)
		}()
	}
	wg.Wait()
	close(results)
	allowed, blocked := 0, 0
	for err := range results {
		switch {
		case err == nil:
			allowed++
		case errors.Is(err, ErrLimit):
			blocked++
		default:
			t.Fatal("unexpected quota ledger error", err)
		}
	}
	if allowed != 3 || blocked != 9 {
		t.Fatalf("concurrent reservations: allowed=%d blocked=%d", allowed, blocked)
	}
	if count, err := Used(ctx, 42); err != nil || count != 3 {
		t.Fatalf("task 42 used=%d err=%v", count, err)
	}
	if err := Reserve(ctx, 43); err != nil {
		t.Fatalf("separate task should have quota: %v", err)
	}
	if count, err := Used(ctx, 43); err != nil || count != 1 {
		t.Fatalf("task 43 used=%d err=%v", count, err)
	}
}

func TestNetworkQuotaMissingConfigAndTaskFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Setenv(dbEnv, "")
	t.Setenv(limitEnv, "")
	if err := Reserve(ctx, 10); err != nil {
		t.Fatal("default should be disabled", err)
	}
	t.Setenv(limitEnv, "3")
	if err := Reserve(ctx, 10); !errors.Is(err, ErrConfig) {
		t.Fatal("partial configuration should fail closed:", err)
	}
	t.Setenv(dbEnv, filepath.Join(t.TempDir(), "quota.sqlite"))
	if err := Reserve(ctx, 0); !errors.Is(err, ErrScope) {
		t.Fatal("unscoped request should fail closed:", err)
	}
}
