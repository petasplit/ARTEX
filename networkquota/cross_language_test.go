package networkquota

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNetworkQuotaGoPythonShareOneAtomicLedger(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		python, err = exec.LookPath("python")
	}
	if err != nil {
		t.Skip("Python is unavailable on this runner")
	}
	dbPath := filepath.Join(t.TempDir(), "quota.sqlite")
	t.Setenv(dbEnv, dbPath)
	t.Setenv(limitEnv, "2")
	ctx := context.Background()
	if err := Reserve(ctx, 52); err != nil {
		t.Fatal("Go first request reservation:", err)
	}
	root, err := filepath.Abs(filepath.Join("..", "skills", "authenticated-browser-engine", "scripts"))
	if err != nil {
		t.Fatal(err)
	}
	code := "import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); " +
		"from shared_quota import SharedQuota; print(int(SharedQuota(Path(sys.argv[2]), 2, 52).reserve()))"
	callPython := func() string {
		t.Helper()
		command := exec.CommandContext(ctx, python, "-c", code, root, dbPath)
		command.Env = append(os.Environ(), "PYTHONNOUSERSITE=1", "PYTHONDONTWRITEBYTECODE=1")
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("Python quota client failed: %v; output: %s", err, output)
		}
		return strings.TrimSpace(string(output))
	}
	if got := callPython(); got != "1" {
		t.Fatalf("Python second reservation: got=%q want=1", got)
	}
	if err := Reserve(ctx, 52); !errors.Is(err, ErrLimit) {
		t.Fatalf("third Go request should be rejected: %v", err)
	}
	if got := callPython(); got != "0" {
		t.Fatalf("third Python request should be rejected: got=%q", got)
	}
	if used, err := Used(ctx, 52); err != nil || used != 2 {
		t.Fatalf("cross-language ledger used=%d err=%v", used, err)
	}
}
