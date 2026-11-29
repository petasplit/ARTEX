package browsercoverage

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func validCheckpoint(t *testing.T) Checkpoint {
	t.Helper()
	var c Checkpoint
	err := json.Unmarshal([]byte(`{"schema":1,"runner":"artex-playwright-python-v1","run_status":"finished","coverage_complete":true,"roles_expected":["member"],"sessions":[{"role":"member","state":"authenticated"}],"routes":[{"url":"https://example.test/profile","requires_auth":true,"role_visits":{"member":{"authenticated":true}}}]}`), &c)
	if err != nil {
		t.Fatal(err)
	}
	c.GeneratedAtUnix = time.Now().Unix()
	return c
}

func TestCompletionRejectsInconsistentMetadata(t *testing.T) {
	for _, scenario := range []string{"valid", "duplicate-role", "blank-role", "duplicate-session", "undeclared-session", "missing-session", "duplicate-route", "query", "credential-url", "missing-visit", "interrupted", "stale", "incomplete-flag", "gaps", "no-protected"} {
		t.Run(scenario, func(t *testing.T) {
			c := validCheckpoint(t)
			switch scenario {
			case "duplicate-role":
				c.RolesExpected = append(c.RolesExpected, "member")
			case "blank-role":
				c.RolesExpected = []string{""}
			case "duplicate-session":
				c.Sessions = append(c.Sessions, c.Sessions[0])
			case "undeclared-session":
				c.Sessions[0].Role = "admin"
			case "missing-session":
				c.Sessions = nil
			case "duplicate-route":
				c.Routes = append(c.Routes, c.Routes[0])
			case "query":
				c.Routes[0].URL += "?token=DO_NOT_EXPOSE"
			case "credential-url":
				c.Routes[0].URL = "https://user:DO_NOT_EXPOSE@example.test/"
			case "missing-visit":
				c.Routes[0].RoleVisits = nil
			case "interrupted":
				c.RunStatus = "interrupted"
			case "stale":
				c.GeneratedAtUnix -= 90000
			case "incomplete-flag":
				c.CoverageComplete = false
			case "gaps":
				c.Gaps = []json.RawMessage{json.RawMessage(`{"route":"DO_NOT_EXPOSE"}`)}
			case "no-protected":
				c.Routes[0].RequiresAuth = false
			}
			s := c.Analyze(time.Now())
			if s.Complete != (scenario == "valid") || (c.Complete(time.Now()) == nil) != s.Complete {
				t.Fatalf("inconsistent completion: %+v", s)
			}
			encoded, _ := json.Marshal(s)
			if strings.Contains(string(encoded), "DO_NOT_EXPOSE") || strings.Contains(string(encoded), "example.test") {
				t.Fatal("summary leaked report data")
			}
		})
	}
}
