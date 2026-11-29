package workflowcheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Decode mappings rather than silently accepting repeated job IDs. Check
// Ubuntu/Bash run blocks with bash -n only; no build commands are executed.
func TestWorkflowSyntax(t *testing.T) {
	paths, err := filepath.Glob("../../.github/workflows/*.yml")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no workflow sources: %v", err)
	}
	bash, _ := exec.LookPath("bash")
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var workflow struct {
				Jobs map[string]struct {
					RunsOn string `yaml:"runs-on"`
					Steps  []struct {
						Name  string
						Shell string
						Run   string
					} `yaml:"steps"`
				} `yaml:"jobs"`
			}
			if err := yaml.Unmarshal(b, &workflow); err != nil {
				t.Fatal(err)
			}
			for name, job := range workflow.Jobs {
				for _, step := range job.Steps {
					if bash == "" || step.Run == "" || (step.Shell != "bash" && !(step.Shell == "" && strings.HasPrefix(job.RunsOn, "ubuntu"))) {
						continue
					}
					cmd := exec.Command(bash, "-n")
					cmd.Stdin = strings.NewReader(step.Run)
					if out, err := cmd.CombinedOutput(); err != nil {
						t.Errorf("job=%s step=%s: %s (%v)", name, step.Name, out, err)
					}
				}
			}
		})
	}
}
