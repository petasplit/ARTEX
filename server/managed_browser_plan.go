package server

// Operator-opted browser-plan tool. The ARTEX server owns the task-scoped
// Chromium, authenticated CDP proxy, lease, revocable token and subprocess.
// This is NOT a platform-wide request quota. Native target-gated tasks are
// refused until origin pin approval is integrated with this browser path.
import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/networkquota"
	actool "github.com/Autumn-27/norma/tool"
)

const managedBrowserTaskEnv = "ARTEX_MANAGED_BROWSER_TASK_IDS"

type managedBrowserPlan struct {
	OperatorApproved bool     `json:"operator_approved_managed_browser"`
	AllowedOrigins   []string `json:"allowed_origins"`
	Roles            []struct {
		UsernameEnv string `json:"username_env"`
		PasswordEnv string `json:"password_env"`
		OTPEnv      string `json:"otp_env"`
		OTPFileEnv  string `json:"otp_file_env"`
		SSO         *struct {
			AllowedIDPOrigins []string `json:"allowed_idp_origins"`
			UsernameEnv       string   `json:"username_env"`
			PasswordEnv       string   `json:"password_env"`
			OTPEnv            string   `json:"otp_env"`
			OTPFileEnv        string   `json:"otp_file_env"`
		} `json:"sso"`
	} `json:"roles"`
	SessionVault struct {
		Enabled   bool   `json:"enabled"`
		Directory string `json:"directory"`
	} `json:"session_vault"`
}

func allowManagedBrowserTask(raw string, taskID int64) bool {
	if taskID <= 0 || len(raw) > 4096 {
		return false
	}
	needle := strconv.FormatInt(taskID, 10)
	for _, item := range strings.Split(raw, ",") {
		if strings.TrimSpace(item) == needle {
			return true
		}
	}
	return false
}

func validManagedTestCredential(name string) bool {
	if !strings.HasPrefix(name, "ARTEX_TEST_") ||
		len(name) <= len("ARTEX_TEST_") || len(name) > 75 {
		return false
	}
	for _, ch := range name[len("ARTEX_TEST_"):] {
		if (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') && ch != '_' {
			return false
		}
	}
	return true
}

// No arbitrary environment inherited. Only selected OS/runtime paths and
// the exact operator-declared test credential names enter the Python child.
func managedBrowserEnv(plan managedBrowserPlan, endpoint string, taskID int64) ([]string, error) {
	if taskID <= 0 {
		return nil, errors.New("managed_browser_task_identity_missing")
	}
	testPrefix := "ARTEX_TEST_T" + strconv.FormatInt(taskID, 10) + "_"
	if !plan.OperatorApproved || len(plan.AllowedOrigins) == 0 ||
		len(plan.AllowedOrigins) > 16 || len(plan.Roles) == 0 || len(plan.Roles) > 6 {
		return nil, errors.New("browser_plan_not_operator_approved")
	}
	names := map[string]bool{}
	for _, k := range []string{"PATH", "SYSTEMROOT", "WINDIR", "HOME", "USERPROFILE",
		"APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL",
		"PLAYWRIGHT_BROWSERS_PATH", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE",
		"NODE_EXTRA_CA_CERTS"} {
		names[k] = true
	}
	for _, role := range plan.Roles {
		refs := []string{role.UsernameEnv, role.PasswordEnv, role.OTPEnv, role.OTPFileEnv}
		if role.SSO != nil {
			refs = append(refs, role.SSO.UsernameEnv, role.SSO.PasswordEnv,
				role.SSO.OTPEnv, role.SSO.OTPFileEnv)
		}
		for _, key := range refs {
			if key == "" {
				continue
			}
			if !validManagedTestCredential(key) || !strings.HasPrefix(key, testPrefix) {
				return nil, errors.New("unapproved_test_credential_name")
			}
			names[key] = true
		}
	}
	var scopedVaultKey string
	if plan.SessionVault.Enabled {
		// Use an independent key for each task. The master never enters a
		// subprocess, and one role's plan cannot decrypt another task's vault
		// even when both test the same hostname with the same role names.
		rawKey, err := base64.StdEncoding.Strict().DecodeString(
			os.Getenv("ARTEX_BROWSER_VAULT_KEY"))
		if err != nil || len(rawKey) != 32 {
			return nil, errors.New("browser_session_master_key_unavailable")
		}
		mac := hmac.New(sha256.New, rawKey)
		_, _ = mac.Write([]byte("artex-managed-vault/v1/task/" +
			strconv.FormatInt(taskID, 10)))
		scopedVaultKey = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
	out := []string{}
	for _, entry := range os.Environ() {
		key, val, ok := strings.Cut(entry, "=")
		if ok && names[key] && len(val) <= 4096 {
			out = append(out, entry)
		}
	}
	out = append(out, "ARTEX_BROWSER_MANAGED_CDP_ENDPOINT="+endpoint,
		"PYTHONNOUSERSITE=1", "PYTHONDONTWRITEBYTECODE=1")
	// The shared SQLite quota is configured by ARTEX itself, never by
	// a worker-supplied browser plan. Python uses this exact DB and task ID.
	quotaDB, quotaLimit, quotaEnabled, quotaErr := networkquota.Config()
	if quotaErr != nil {
		return nil, errors.New("invalid_shared_network_quota_configuration")
	}
	if quotaEnabled {
		out = append(out,
			"ARTEX_NETWORK_QUOTA_DB="+quotaDB,
			"ARTEX_NETWORK_QUOTA_LIMIT="+strconv.Itoa(quotaLimit),
			"ARTEX_NETWORK_QUOTA_TASK_ID="+strconv.FormatInt(taskID, 10))
	}
	if scopedVaultKey != "" {
		out = append(out, "ARTEX_BROWSER_VAULT_KEY="+scopedVaultKey)
	}
	return out, nil
}

// The managed runner's role-specific session vault is confined to this
// intent, never a caller-supplied absolute path or another task's directory.
func managedBrowserVaultConfined(plan managedBrowserPlan) bool {
	if !plan.SessionVault.Enabled {
		return true
	}
	return filepath.Clean(plan.SessionVault.Directory) == "browser-vault" &&
		plan.SessionVault.Directory != ""
}

func managedBrowserPython() (string, []string) {
	if bundled := os.Getenv("ARTEX_BUNDLED_PYTHON"); bundled != "" {
		// Self-contained executable: do not fall back to ambient Python if
		// the packaged interpreter was removed or damaged after extraction.
		if st, err := os.Lstat(bundled); err == nil && st.Mode().IsRegular() &&
			st.Mode()&os.ModeSymlink == 0 {
			return bundled, nil
		}
		return "", nil
	}
	if runtime.GOOS == "windows" {
		if py, err := exec.LookPath("py.exe"); err == nil {
			return py, []string{"-3"}
		}
	}
	for _, name := range []string{"python3", "python"} {
		if py, err := exec.LookPath(name); err == nil {
			return py, nil
		}
	}
	return "", nil
}

func boundedManagedFile(path string, max int64) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode().IsRegular() &&
		st.Size() > 2 && st.Size() <= max && st.Mode()&os.ModeSymlink == 0
}

// quotaTrustedManagedBrowserTool is constructed only by ARTEX itself and
// carries a compiled transport identity through schema and usage decorators.
type quotaTrustedManagedBrowserTool struct{ actool.CoreTool }

func (quotaTrustedManagedBrowserTool) QuotaManagedBrowserIdentity() bool { return true }

func (s *Server) toolRunManagedBrowserPlan() actool.CoreTool {
	tool := wrTool("run_managed_browser_plan",
		"Validate, check native target pins, or run the fixed task/intent browser-plan.json through the ARTEX server-owned shared Chromium. "+
			"Requires ARTEX_MANAGED_BROWSER_TASK_IDS, ARTEX_MANAGED_BROWSER_ORIGINS_T<id>, and ARTEX_MANAGED_BROWSER_PLAN_SHA256_T<id> in the server environment. "+
			"Use only declared test accounts and in-scope origins. This runner refuses tasks whose separate target approval gate is enabled; "+
			"it cannot bypass CAPTCHA or hardware MFA. No CDP token or script path is accepted from the agent.",
		objSchema(map[string]any{
			"mode": strParam("validate, check_pins, or run"),
		}, "mode"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var cmdArgs struct {
				Mode string `json:"mode"`
			}
			if json.Unmarshal(in, &cmdArgs) != nil ||
				(cmdArgs.Mode != "validate" && cmdArgs.Mode != "check_pins" && cmdArgs.Mode != "run") {
				return actool.Errorf("mode must be validate, check_pins, or run"), nil
			}
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID <= 0 || ri.IntentID <= 0 ||
				!allowManagedBrowserTask(os.Getenv(managedBrowserTaskEnv), ri.TaskID) {
				return actool.Errorf("operator authorization for this task is required"), nil
			}
			task, ok := s.m.Task(strconv.FormatInt(ri.TaskID, 10))
			if !ok || task == nil {
				return actool.Errorf("managed browser task unavailable"), nil
			}
			if cmdArgs.Mode == "run" && task.targetGate.Load() &&
				os.Getenv("ARTEX_MANAGED_BROWSER_PINNED_EGRESS_ENFORCED") != "1" {
				return actool.Errorf("native target gate enabled: managed browser requires independently enforced OS egress confinement before using the pinned proxy"), nil
			}
			dir := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(ri.TaskID, 10),
				"i"+strconv.FormatInt(ri.IntentID, 10))
			planPath := filepath.Join(dir, "browser-plan.json")
			script := filepath.Join(s.skillDir, "authenticated-browser-engine", "scripts", "crawl.py")
			if !boundedManagedFile(planPath, 1<<20) || !boundedManagedFile(script, 1<<20) {
				return actool.Errorf("fixed browser plan or packaged runner is unavailable"), nil
			}
			content, err := os.ReadFile(planPath)
			if err != nil {
				return actool.Errorf("browser plan unreadable"), nil
			}
			// Bind every worker-writable plan setting (including signup and
			// SSO controls) to an operator-approved exact-content SHA-256.
			// Python independently verifies the bytes it subsequently reads.
			digest, digestErr := approvedManagedPlanDigest(content,
				os.Getenv(managedBrowserPlanDigestPrefix+strconv.FormatInt(ri.TaskID, 10)))
			if digestErr != nil {
				return actool.Errorf("managed browser plan contents require separate operator SHA-256 approval"), nil
			}
			var plan managedBrowserPlan
			if json.Unmarshal(content, &plan) != nil || !plan.OperatorApproved {
				return actool.Errorf("managed browser plan is not operator-approved"), nil
			}
			if !managedBrowserVaultConfined(plan) {
				return actool.Errorf("managed browser encrypted session directory must be browser-vault inside this intent"), nil
			}
			// The plan lives in an agent-writable intent workspace. Never treat
			// its own approval flag or origins as operator-enforced scope.
			// This separate task-specific environment setting cannot be
			// expanded by a worker editing browser-plan.json.
			operatorOrigins := os.Getenv(managedBrowserOriginsPrefix +
				strconv.FormatInt(ri.TaskID, 10))
			if managedOperatorApprovesPlan(plan, operatorOrigins) != nil {
				return actool.Errorf("managed browser origins require separate per-task operator approval"), nil
			}
			if cmdArgs.Mode == "check_pins" {
				// DNS/pin preflight checks only the operator-approved plan origins.
				// It never launches Chromium and never grants an execution permit.
				summary, err := checkManagedBrowserPins(ctx, task, plan)
				if err != nil {
					return actool.Errorf("native target pin preflight unavailable or incomplete"), nil
				}
				return jsonResult(summary)
			}
			python, prefix := managedBrowserPython()
			if python == "" {
				return actool.Errorf("Python is required for browser plan validation or execution"), nil
			}
			if cmdArgs.Mode == "validate" {
				// Validation is purely local: do not start Chromium, issue a
				// CDP token, acquire the shared-browser lease or consume a
				// browser-call reservation merely to parse a plan.
				environment, err := managedBrowserEnv(plan, "", ri.TaskID)
				if err != nil {
					return actool.Errorf("managed browser credential policy invalid"), nil
				}
				environment = append(environment, managedBrowserChildPlanDigestEnv+"="+digest)
				validationCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
				defer cancel()
				argv := append(append([]string{}, prefix...), script,
					"--plan", planPath, "--out", filepath.Join(dir, "assessment-input.json"),
					"--validate-only")
				command := exec.CommandContext(validationCtx, python, argv...)
				command.Dir = dir
				command.Env = environment
				applyExecCredential(command, s.execPriv)
				if command.Run() != nil {
					return actool.Errorf("managed browser plan validation failed"), nil
				}
				return actool.Text("Managed browser plan validated offline without launching Chromium"), nil
			}
			if s.browser == nil {
				return actool.Errorf("ARTEX shared browser unavailable"), nil
			}
			var proxy, ca string
			foundMCP := false
			if s.m.pg != nil {
				list, e := s.m.pg.ListMCP()
				if e == nil {
					for _, m := range list {
						if isSharedBrowserMCP(m) {
							proxy, ca = browserMCPProxy(jsonStrSlice(m.Args), jsonStrMap(m.Env))
							foundMCP = true
							break
						}
					}
				}
			}
			if !foundMCP {
				return actool.Errorf("ARTEX shared browser MCP configuration missing"), nil
			}
			timeout, timeoutErr := managedBrowserTimeout(os.Getenv(managedBrowserTimeoutEnv))
			if timeoutErr != nil {
				return actool.Errorf("managed browser timeout operator configuration invalid"), nil
			}
			holder, label := browserRunHolder(ri, "worker")
			runCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			if task.targetGate.Load() {
				// The original recording proxy does not enforce ARTEX's native
				// DNS/IP pins. Use a task-scoped pinned proxy instead, and trust
				// the site's normal TLS certificate chain (no capture CA).
				// The operator must *also* enforce direct-egress blocking for
				// Chromium using OS firewall policy: proxy flags alone are not
				// an egress security boundary.
				pinnedProxy, e := newPinnedBrowserProxy(
					task.targetScope(0), managedBrowserDeclaredOrigins(plan))
				if e != nil {
					return actool.Errorf("native browser pin proxy requires a working target gate, operator origins, and shared quota"), nil
				}
				proxy, e = pinnedProxy.start(runCtx)
				if e != nil {
					return actool.Errorf("native browser pin proxy unavailable"), nil
				}
				defer pinnedProxy.close()
				ca = ""
			}
			if s.browser.Ensure(runCtx, browserProfileScope(ri), proxy, ca, holder) != nil {
				return actool.Errorf("shared browser unavailable or held by another run"), nil
			}
			if s.browser.AgentGate(runCtx, holder, label, "browser_navigate") != "" {
				return actool.Errorf("shared browser requires operator handoff or is busy"), nil
			}
			defer s.browser.AgentDone(holder)
			// Charge the same task ledger used by native Playwright MCP tools;
			// a single plan call counts as one tool invocation, while the
			// Python runner separately limits the HTTP requests it initiates.
			allowed, budgetErr := sharedNativeBrowserTracker(s.m.dir).reserve(
				ri.TaskID, ri.IntentID, "run_managed_browser_plan")
			if budgetErr != nil || !allowed {
				return actool.Errorf(nativeBrowserQuotaRefusal()), nil
			}
			endpoint, revoke, e := s.browser.IssueMCPEndpoint(holder)
			if e != nil {
				return actool.Errorf("managed browser CDP connection unavailable"), nil
			}
			defer revoke()
			environment, e := managedBrowserEnv(plan, endpoint, ri.TaskID)
			if e != nil {
				return actool.Errorf("managed browser credential policy invalid"), nil
			}
			environment = append(environment, managedBrowserChildPlanDigestEnv+"="+digest)
			argv := append(append([]string{}, prefix...), script,
				"--plan", planPath, "--out", filepath.Join(dir, "assessment-input.json"), "--managed")
			command := exec.CommandContext(runCtx, python, argv...)
			command.Dir = dir
			command.Env = environment
			applyExecCredential(command, s.execPriv)
			// Never echo subprocess stderr/stdout: it may contain private page
			// details or the ephemeral CDP bearer token.
			if command.Run() != nil {
				return actool.Errorf("managed browser failed or needs an operator; inspect private browser progress"), nil
			}
			report := readBrowserCoverage(s.m.dir, strconv.FormatInt(ri.TaskID, 10))
			for _, item := range report.Intents {
				if item.IntentID == ri.IntentID {
					return jsonResult(map[string]any{
						"intent_id":             ri.IntentID,
						"coverage_complete":     item.CoverageComplete,
						"routes_discovered":     item.RoutesDiscovered,
						"routes_visited":        item.RoutesVisited,
						"expected_roles":        item.ExpectedRoles,
						"authenticated_roles":   item.AuthenticatedRoles,
						"outstanding_gaps":      item.OutstandingGaps,
						"browser_http_requests": item.Requests,
						"note":                  "Navigation evidence only, not a vulnerability finding",
					})
				}
			}
			return actool.Text("Browser run finished, but no validated assessment output was found"), nil
		})
	return quotaTrustedManagedBrowserTool{CoreTool: tool}
}

func (s *Server) seedManagedBrowserPlanTool() {
	if strings.TrimSpace(os.Getenv(managedBrowserTaskEnv)) == "" || s.m.pg == nil {
		return
	}
	tool := s.toolRunManagedBrowserPlan()
	schema, _ := json.Marshal(tool.InputSchema())
	agents, _ := json.Marshal([]string{"worker"})
	_ = s.m.pg.SeedTool(tool.Name(), tool.Description(), schema, agents)
}
