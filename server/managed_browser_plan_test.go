package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestManagedBrowserTaskExplicitAuthorization(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		id   int64
		want bool
	}{
		{"12,14, 20", 14, true},
		{"12,14,20", 1, false},
		{"112,113", 12, false},
		{"002,1", 2, false},
		{"2", 2, true},
		{"", 2, false},
		{"12", 0, false},
	} {
		if got := allowManagedBrowserTask(tc.raw, tc.id); got != tc.want {
			t.Fatalf("operator authorization %q id=%d got %v want %v", tc.raw, tc.id, got, tc.want)
		}
	}
}

func TestManagedBrowserTestCredentialAllowlist(t *testing.T) {
	for _, name := range []string{"ARTEX_TEST_MEMBER", "ARTEX_TEST_ADMIN_OTP", "ARTEX_TEST_1"} {
		if !validManagedTestCredential(name) {
			t.Fatalf("valid test variable refused: %q", name)
		}
	}
	for _, name := range []string{"", "ARTEX_TEST_", "AWS_SECRET_ACCESS_KEY",
		"ARTEX_TEST_member", "ARTEX_TEST_X-FOO", "ARTEX_BROWSER_VAULT_KEY"} {
		if validManagedTestCredential(name) {
			t.Fatalf("unsafe secret variable allowed: %q", name)
		}
	}
}

func TestManagedBrowserVaultConfinedToIntent(t *testing.T) {
	var plan managedBrowserPlan
	plan.SessionVault.Enabled = true
	for _, path := range []string{"../other-task", "/tmp/other", "C:\\other", ""} {
		plan.SessionVault.Directory = path
		if managedBrowserVaultConfined(plan) {
			t.Fatalf("managed runner accepted external vault path %q", path)
		}
	}
	plan.SessionVault.Directory = "browser-vault"
	if !managedBrowserVaultConfined(plan) {
		t.Fatal("dedicated intent vault path rejected")
	}
	plan.SessionVault.Directory = "./browser-vault"
	if !managedBrowserVaultConfined(plan) {
		t.Fatal("normalized relative vault path rejected")
	}
	plan.SessionVault.Enabled = false
	plan.SessionVault.Directory = "../unused"
	if !managedBrowserVaultConfined(plan) {
		t.Fatal("disabled vault should not require a directory")
	}
}

func TestManagedBrowserVaultDerivesDistinctTaskKeys(t *testing.T) {
	var plan managedBrowserPlan
	if err := json.Unmarshal([]byte(`{
		"operator_approved_managed_browser": true,
		"allowed_origins": ["https://lab.example.test"],
		"roles": [{}],
		"session_vault": {"enabled": true}
	}`), &plan); err != nil {
		t.Fatal(err)
	}
	const master = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	t.Setenv("ARTEX_BROWSER_VAULT_KEY", master)
	env42, err := managedBrowserEnv(plan, "ws://127.0.0.1:1234/cdp/a", 42)
	if err != nil {
		t.Fatal(err)
	}
	env43, err := managedBrowserEnv(plan, "ws://127.0.0.1:1234/cdp/a", 43)
	if err != nil {
		t.Fatal(err)
	}
	vault := func(entries []string) string {
		for _, entry := range entries {
			if strings.HasPrefix(entry, "ARTEX_BROWSER_VAULT_KEY=") {
				return strings.TrimPrefix(entry, "ARTEX_BROWSER_VAULT_KEY=")
			}
		}
		return ""
	}
	if vault(env42) == "" || vault(env43) == "" || vault(env42) == vault(env43) ||
		vault(env42) == master || vault(env43) == master {
		t.Fatal("task-scoped derived keys must be independent of each other and the master")
	}
	t.Setenv("ARTEX_BROWSER_VAULT_KEY", "not-a-key")
	if _, err := managedBrowserEnv(plan, "ws://127.0.0.1:1234/cdp/a", 42); err == nil {
		t.Fatal("invalid master vault key should fail closed")
	}
}

func TestManagedBrowserChildEnvironmentNoAmbientServerSecrets(t *testing.T) {
	var plan managedBrowserPlan
	if err := json.Unmarshal([]byte(`{
		"operator_approved_managed_browser": true,
		"allowed_origins":["https://lab.example.test"],
		"roles":[{
			"username_env":"ARTEX_TEST_T42_USER",
			"password_env":"ARTEX_TEST_T42_PASSWORD",
			"otp_env":"ARTEX_TEST_T42_OTP"
		}]
	}`), &plan); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_TEST_T42_USER", "test@example.test")
	t.Setenv("ARTEX_TEST_T42_PASSWORD", "TEST_PRIVATE_PASSWORD")
	t.Setenv("ARTEX_TEST_T42_OTP", "123456")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "DONT_INHERIT_THIS")
	t.Setenv("ARTEX_PG_DSN", "DONT_INHERIT_THIS_EITHER")
	const endpoint = "ws://127.0.0.1:30001/cdp/" +
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
		"/devtools/browser"
	env, err := managedBrowserEnv(plan, endpoint, 42)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(env, "\n")
	for _, want := range []string{"ARTEX_TEST_T42_USER=", "ARTEX_TEST_T42_PASSWORD=", "ARTEX_TEST_T42_OTP="} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing explicitly approved test credential %s", want)
		}
	}
	for _, private := range []string{"AWS_SECRET_ACCESS_KEY", "ARTEX_PG_DSN", "DONT_INHERIT_THIS"} {
		if strings.Contains(joined, private) {
			t.Fatal("unrelated server secret leaked to browser subprocess")
		}
	}
	if !strings.Contains(joined, "ARTEX_BROWSER_MANAGED_CDP_ENDPOINT=") {
		t.Fatal("managed endpoint absent")
	}
	plan.Roles[0].PasswordEnv = "ARTEX_TEST_T43_PASSWORD"
	if _, err := managedBrowserEnv(plan, endpoint, 42); err == nil {
		t.Fatal("unapproved secret variable accepted")
	}
}

func TestManagedBrowserAndMCPShareOneTaskBudget(t *testing.T) {
	t.Setenv("ARTEX_NATIVE_BROWSER_TOOL_LIMIT", "2")
	root := t.TempDir()
	fromMCP := sharedNativeBrowserTracker(root)
	fromManaged := sharedNativeBrowserTracker(root)
	if fromMCP != fromManaged {
		t.Fatal("MCP and managed browser tool cannot use separate task ledgers")
	}
	if ok, err := fromMCP.reserve(42, 1, "mcp__browser__browser_snapshot"); err != nil || !ok {
		t.Fatal("first native MCP reservation failed", err)
	}
	if ok, err := fromManaged.reserve(42, 1, "run_managed_browser_plan"); err != nil || !ok {
		t.Fatal("managed runner did not share budget", err)
	}
	if ok, err := fromMCP.reserve(42, 2, "mcp__browser__browser_navigate"); err != nil || ok {
		t.Fatal("browser quota exceeded across MCP/managed tools without refusal", err)
	}
}

func TestManagedBrowserPlanFileMustBeRegular(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "plan.json")
	if err := os.WriteFile(file, []byte(`{"operator_approved_managed_browser":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !boundedManagedFile(file, 1<<20) {
		t.Fatal("small regular file rejected")
	}
	link := filepath.Join(root, "linked-plan.json")
	if os.Symlink(file, link) == nil && boundedManagedFile(link, 1<<20) {
		t.Fatal("symlinked browser plan allowed")
	}
}

func TestManagedBrowserToolCannotSelfAuthorize(t *testing.T) {
	t.Setenv(managedBrowserTaskEnv, "")
	s := &Server{}
	tool := s.toolRunManagedBrowserPlan()
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 55, IntentID: 22})
	if _, err := tool.Call(ctx, json.RawMessage(`{"mode":"run"}`), nil); err != nil {
		t.Fatalf("normal policy refusal should return tool error result: %v", err)
	}
}

func TestManagedBrowserBundledPythonNeverUsesExternalInterpreter(t *testing.T) {
	bundled := filepath.Join(t.TempDir(), "python.exe")
	t.Setenv("ARTEX_BUNDLED_PYTHON", bundled)
	if got, _ := managedBrowserPython(); got != "" {
		t.Fatalf("missing bundled interpreter silently fell back to %q", got)
	}
	if err := os.WriteFile(bundled, []byte("fake python for path detection"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, argv := managedBrowserPython(); got != bundled || len(argv) != 0 {
		t.Fatalf("bundled Python path not selected: %q args=%v", got, argv)
	}
	link := filepath.Join(filepath.Dir(bundled), "linked-python.exe")
	if err := os.Symlink(bundled, link); err == nil {
		t.Setenv("ARTEX_BUNDLED_PYTHON", link)
		if got, _ := managedBrowserPython(); got != "" {
			t.Fatal("bundled interpreter symlink must not be executed")
		}
	}
}
