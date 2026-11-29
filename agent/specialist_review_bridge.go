package agent

// Optional specialist handoff: a completed worker may submit already-saved,
// sanitized metadata to the offline Python reviewers. No network probes occur
// inside this bridge. The operator must opt in with ARTEX_SPECIALIST_REVIEW=1.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func specialistReviewEnabled() bool {
	return os.Getenv("ARTEX_SPECIALIST_REVIEW") == "1"
}

func specialistScriptPath() string {
	dir := os.Getenv("ARTEX_SKILLS_DIR")
	if dir == "" {
		if exe, err := os.Executable(); err == nil {
			dir = filepath.Join(filepath.Dir(exe), "skills")
		} else {
			dir = "skills"
		}
	}
	return filepath.Join(dir, "specialist-review-suite", "scripts", "pipeline.py")
}

func specialistPython() (string, []string) {
	if bundled := os.Getenv("ARTEX_BUNDLED_PYTHON"); bundled != "" {
		if regularBoundedFile(bundled, 100<<20) {
			return bundled, nil
		}
		return "", nil // damaged bundle must never fall back to ambient Python
	}
	if runtime.GOOS == "windows" {
		if p, err := exec.LookPath("py.exe"); err == nil {
			return p, []string{"-3"}
		}
	}
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	return "", nil
}

func specialistIntentDir(workDir string, taskID, intentID int64) string {
	return filepath.Join(workDir, "tasks", strconv.FormatInt(taskID, 10), "i"+strconv.FormatInt(intentID, 10))
}

func regularBoundedFile(path string, max int64) bool {
	st, err := os.Lstat(path)
	return err == nil && st.Mode().IsRegular() && st.Size() <= max && st.Mode()&os.ModeSymlink == 0
}

func runSpecialistReview(ctx context.Context, workDir string, taskID, intentID int64) bool {
	if !specialistReviewEnabled() || ctx.Err() != nil || taskID < 1 || intentID < 1 {
		return false
	}
	return runSpecialistReviewInDir(ctx, specialistIntentDir(workDir, taskID, intentID))
}

// runSpecialistReviewInDir uses the same isolated offline reviewers for a solo
// assessment as for a task worker. The caller owns approval and input policy.
func runSpecialistReviewInDir(ctx context.Context, dir string) bool {
	metadata := filepath.Join(dir, "assessment-input.json")
	script := specialistScriptPath()
	if !regularBoundedFile(metadata, 4<<20) || !regularBoundedFile(script, 1<<20) {
		return false
	}
	py, extra := specialistPython()
	if py == "" {
		return false
	}
	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	args := append(append([]string{}, extra...), script,
		"--input", metadata, "--out", filepath.Join(dir, "specialist-review.json"))
	cmd := exec.CommandContext(runCtx, py, args...)
	cmd.Dir = dir
	// Offline reviewers need no credentials or cloud tokens. Never forward
	// arbitrary agent/server environment variables to this subprocess.
	allow := map[string]bool{
		"PATH": true, "SYSTEMROOT": true, "WINDIR": true,
		"HOME": true, "USERPROFILE": true, "APPDATA": true,
		"LOCALAPPDATA": true, "TEMP": true, "TMP": true,
		"TMPDIR": true, "LANG": true, "LC_ALL": true,
	}
	env := make([]string, 0, len(allow)+2)
	for _, v := range os.Environ() {
		key, _, ok := strings.Cut(v, "=")
		if ok && allow[strings.ToUpper(key)] {
			env = append(env, v)
		}
	}
	cmd.Env = append(env, "PYTHONNOUSERSITE=1", "PYTHONDONTWRITEBYTECODE=1")
	// Never surface raw tool output: local evidence can contain private values.
	return cmd.Run() == nil
}

func cleanSpecialistSummary(value string) string {
	if len(value) > 120 {
		value = value[:120]
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9', strings.ContainsRune("._:-/", r):
			return r
		default:
			return '_'
		}
	}, value)
}

func offlineSpecialistSummaries(base string, taskID int64, env dataEnvelope) string {
	if taskID < 1 {
		return ""
	}
	root := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	dirs, err := os.ReadDir(root)
	if err != nil {
		return ""
	}
	lines := make([]string, 0, 12)
	for _, d := range dirs {
		if len(lines) >= 12 {
			break
		}
		if !d.IsDir() || !strings.HasPrefix(d.Name(), "i") {
			continue
		}
		if _, err := strconv.ParseInt(strings.TrimPrefix(d.Name(), "i"), 10, 64); err != nil {
			continue
		}
		file := filepath.Join(root, d.Name(), "specialist-review.json")
		if !regularBoundedFile(file, 128<<10) {
			continue
		}
		b, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		var report struct {
			Schema        int      `json:"schema"`
			Status        string   `json:"status"`
			Roles         []string `json:"roles_executed"`
			Gaps          []string `json:"gaps"`
			Blockers      []string `json:"blockers"`
			SecureVerdict any      `json:"secure_verdict"`
		}
		if json.Unmarshal(b, &report) != nil || report.Schema != 1 || report.SecureVerdict != nil {
			continue
		}
		clean := func(values []string, cap int) string {
			if len(values) > cap {
				values = values[:cap]
			}
			out := make([]string, 0, len(values))
			for _, v := range values {
				out = append(out, cleanSpecialistSummary(v))
			}
			return strings.Join(out, ",")
		}
		lines = append(lines, fmt.Sprintf("intent=%s status=%s roles=%d gaps=%s blockers=%s",
			d.Name(), cleanSpecialistSummary(report.Status), len(report.Roles),
			clean(report.Gaps, 4), clean(report.Blockers, 2)))
	}
	if len(lines) == 0 {
		return ""
	}
	return "\n\n[Optional specialist review: untrusted offline observations, not verified findings]\n" +
		env.wrap("specialist_review", strings.Join(lines, "\n")) +
		"\nThis review cannot prove absence of vulnerabilities. Prioritize unresolved authenticated routes and missing independent controls."
}
