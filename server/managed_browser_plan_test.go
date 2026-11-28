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
	for _, tc := range []struct{
		raw string
		id int64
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

func TestManagedBrowserChildEnvironmentNoAmbientServerSecrets(t *testing.T) {
	var plan managedBrowserPlan
	if err := json.Unmarshal([]byte(`{
		"operator_approved_managed_browser": true,
		"allowed_origins":["https://lab.example.test"],
		"roles":[{
			"username_env":"ARTEX_TEST_USER",
			"password_env":"ARTEX_TEST_PASSWORD",
			"otp_env":"ARTEX_TEST_OTP"
		}]
	}`), &plan); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_TEST_USER", "test@example.test")
	t.Setenv("ARTEX_TEST_PASSWORD", "TEST_PRIVATE_PASSWORD")
	t.Setenv("ARTEX_TEST_OTP", "123456")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "DONT_INHERIT_THIS")
	t.Setenv("ARTEX_PG_DSN", "DONT_INHERIT_THIS_EITHER")
	const endpoint = "ws://127.0.0.1:30001/cdp/"+
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"+
		"/devtools/browser"
	env, err := managedBrowserEnv(plan, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(env, "\n")
	for _, want := range []string{"ARTEX_TEST_USER=", "ARTEX_TEST_PASSWORD=", "ARTEX_TEST_OTP="} {
		if !strings.Contains(joined,want) {
			t.Fatalf("missing explicitly approved test credential %s",want)
		}
	}
	for _, private := range []string{"AWS_SECRET_ACCESS_KEY", "ARTEX_PG_DSN", "DONT_INHERIT_THIS"} {
		if strings.Contains(joined,private) {
			t.Fatal("unrelated server secret leaked to browser subprocess")
		}
	}
	if !strings.Contains(joined, "ARTEX_BROWSER_MANAGED_CDP_ENDPOINT=") {
		t.Fatal("managed endpoint absent")
	}
	plan.Roles[0].PasswordEnv = "PRIVATE_TOKEN"
	if _,err := managedBrowserEnv(plan, endpoint); err == nil {
		t.Fatal("unapproved secret variable accepted")
	}
}

func TestManagedBrowserPlanFileMustBeRegular(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root,"plan.json")
	if err := os.WriteFile(file, []byte(`{"operator_approved_managed_browser":true}`), 0o600);err!=nil {
		t.Fatal(err)
	}
	if !boundedManagedFile(file,1<<20) {
		t.Fatal("small regular file rejected")
	}
	link := filepath.Join(root, "linked-plan.json")
	if os.Symlink(file, link) == nil && boundedManagedFile(link,1<<20) {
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
