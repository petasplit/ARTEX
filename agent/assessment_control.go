package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// assessmentController is the solo agent's structured, durable work queue.
// The record is an execution plan, not independent proof of a vulnerability.
type assessmentController struct {
	mu           sync.Mutex
	path         string
	data         assessmentState
	capabilities []assessmentCapability
}

const maxAssessmentBytes = 8 << 20

type assessmentCapability struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func (c *assessmentController) indexTools(tools []actool.CoreTool) {
	for _, t := range tools {
		d := t.Description()
		if len(d) > 160 {
			d = d[:160]
		}
		c.capabilities = append(c.capabilities, assessmentCapability{t.Name(), d})
	}
}

type assessmentState struct {
	Schema           int                          `json:"schema"`
	Stage            string                       `json:"stage"`
	Outcome          string                       `json:"outcome"`
	Scope            string                       `json:"scope,omitempty"`
	UpdatedAt        time.Time                    `json:"updated_at"`
	Coverage         map[string]assessmentItem    `json:"coverage"`
	Hypotheses       map[string]assessmentItem    `json:"hypotheses"`
	Specialists      map[string]assessmentItem    `json:"specialists"`
	Findings         map[string]assessmentFinding `json:"findings"`
	Observed         map[string]string            `json:"observed_tool_results,omitempty"`
	ObservedOrder    []string                     `json:"observed_order,omitempty"`
	BrowserImport    string                       `json:"browser_import,omitempty"`
	SpecialistImport string                       `json:"specialist_import,omitempty"`
}

type assessmentItem struct {
	Status      string `json:"status"`
	Role        string `json:"role,omitempty"`
	Method      string `json:"method,omitempty"`
	Surface     string `json:"surface,omitempty"`
	Risk        string `json:"risk,omitempty"`
	Description string `json:"description,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Expected    string `json:"expected,omitempty"`
	Observation string `json:"observation,omitempty"`
	NextAction  string `json:"next_action,omitempty"`
	Blocker     string `json:"blocker,omitempty"`
}

type assessmentFinding struct {
	Hypothesis string `json:"hypothesis"`
	Evidence   string `json:"evidence"`
	Control    string `json:"control"`
	Recheck    string `json:"recheck"`
}

var assessmentStages = []string{"scope", "map", "auth", "test", "verify", "report"}

func openAssessmentController(dir string) (*assessmentController, error) {
	c := &assessmentController{path: filepath.Join(dir, "assessment-state.json")}
	c.data = assessmentState{Schema: 1, Stage: "scope", Outcome: "running", Coverage: map[string]assessmentItem{}, Hypotheses: map[string]assessmentItem{}, Specialists: map[string]assessmentItem{}, Findings: map[string]assessmentFinding{}, Observed: map[string]string{}}
	if info, err := os.Lstat(c.path); err == nil {
		if !info.Mode().IsRegular() || info.Size() > maxAssessmentBytes {
			return nil, fmt.Errorf("unsafe assessment state")
		}
		b, err := os.ReadFile(c.path)
		if err != nil {
			return nil, err
		}
		var prior assessmentState
		if err := json.Unmarshal(b, &prior); err != nil || prior.Schema != 1 || prior.Coverage == nil || prior.Hypotheses == nil || prior.Specialists == nil || prior.Findings == nil {
			return nil, fmt.Errorf("invalid assessment state")
		}
		c.data = prior
		if c.data.Observed == nil {
			c.data.Observed = map[string]string{}
		}
		if c.data.BrowserImport != "" && !c.evidence("browser:assessment-input.json") {
			for key, item := range c.data.Coverage {
				if item.Evidence == "browser:assessment-input.json" && (item.Status == "visited" || item.Status == "verified") {
					item.Status, item.Blocker = "blocked", "browser evidence changed or expired"
					c.data.Coverage[key] = item
				}
			}
			c.data.BrowserImport = ""
			c.data.Outcome, c.data.Stage = "running", "auth"
			if err := c.save(); err != nil {
				return nil, err
			}
		}
		if c.data.SpecialistImport != "" && !c.evidence("specialist:specialist-review.json") {
			for key, item := range c.data.Specialists {
				if item.Evidence == "specialist:specialist-review.json" {
					item.Status, item.Blocker = "blocked", "review changed or expired"
					c.data.Specialists[key] = item
				}
			}
			c.data.SpecialistImport = ""
			c.data.Outcome = "running"
			if c.data.Stage == "report" {
				c.data.Stage = "verify"
			}
			if err := c.save(); err != nil {
				return nil, err
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return c, nil
}

// observe records successful tool results, not their arguments or response data.
// An observed call is only provenance; the verifier must still inspect its output.
func (c *assessmentController) observe(a db.Activity) error {
	if a.Kind != "tool_result" || a.IsError || a.ToolUseID == "" || a.Tool == "assessment_control" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.data.Observed) >= 1000 {
		return nil
	}
	if _, exists := c.data.Observed[a.ToolUseID]; !exists {
		c.data.ObservedOrder = append(c.data.ObservedOrder, a.ToolUseID)
	}
	c.data.Observed[a.ToolUseID] = a.Tool
	return c.save()
}

func (c *assessmentController) evidence(ref string) bool {
	if ref == "specialist:specialist-review.json" && c.data.SpecialistImport != "" {
		path := filepath.Join(filepath.Dir(c.path), "specialist-review.json")
		if !regularBoundedFile(path, 128<<10) {
			return false
		}
		st, err := os.Stat(path)
		if err != nil || time.Since(st.ModTime()) > 24*time.Hour {
			return false
		}
		b, err := os.ReadFile(path)
		return err == nil && fmt.Sprintf("%x", sha256.Sum256(b)) == c.data.SpecialistImport
	}
	if ref == "browser:assessment-input.json" && c.data.BrowserImport != "" {
		path := filepath.Join(filepath.Dir(c.path), "assessment-input.json")
		if !regularBoundedFile(path, 4<<20) {
			return false
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		var report browserCheckpoint
		if json.Unmarshal(b, &report) != nil {
			return false
		}
		now := time.Now().Unix()
		return report.GeneratedAtUnix >= now-86400 && report.GeneratedAtUnix <= now+300 && fmt.Sprintf("%x", sha256.Sum256(b)) == c.data.BrowserImport
	}
	if !strings.HasPrefix(ref, "tool:") {
		return false
	}
	_, ok := c.data.Observed[strings.TrimPrefix(ref, "tool:")]
	return ok
}

func (c *assessmentController) importBrowser() error {
	path := filepath.Join(filepath.Dir(c.path), "assessment-input.json")
	if !regularBoundedFile(path, 4<<20) {
		return fmt.Errorf("no bounded browser assessment report in this session")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var report browserCheckpoint
	if err := json.Unmarshal(b, &report); err != nil || report.Schema != 1 || report.Runner != "artex-playwright-python-v1" {
		return fmt.Errorf("unsupported browser assessment report")
	}
	now := time.Now().Unix()
	if report.GeneratedAtUnix < now-86400 || report.GeneratedAtUnix > now+300 {
		return fmt.Errorf("stale browser assessment report")
	}
	ref := "browser:assessment-input.json"
	if c.data.BrowserImport != "" && c.data.BrowserImport != fmt.Sprintf("%x", sha256.Sum256(b)) {
		for key, item := range c.data.Specialists {
			if item.Evidence == "specialist:specialist-review.json" {
				delete(c.data.Specialists, key)
			}
		}
		c.data.SpecialistImport = ""
		c.data.Outcome = "running"
	}
	for key, item := range c.data.Coverage {
		if item.Evidence == ref {
			delete(c.data.Coverage, key)
		}
	}
	for _, session := range report.Sessions {
		if session.Role == "" {
			continue
		}
		status, blocker := "verified", ""
		if session.State != "authenticated" {
			status, blocker = "blocked", "login unverified"
		}
		key := session.Role + "|BROWSER|login|auth"
		c.data.Coverage[key] = assessmentItem{Role: session.Role, Method: "BROWSER", Surface: "login", Risk: "auth", Status: status, Evidence: ref, Blocker: blocker}
	}
	for _, route := range report.Routes {
		if route.URL == "" {
			continue
		}
		for _, role := range report.RolesExpected {
			status, blocker := "discovered", ""
			if visit, ok := route.RoleVisits[role]; ok && visit.Authenticated {
				status = "visited"
			} else if route.RequiresAuth {
				status, blocker = "blocked", "protected route unvisited"
			}
			key := role + "|BROWSER|" + route.URL + "|navigation"
			c.data.Coverage[key] = assessmentItem{Role: role, Method: "BROWSER", Surface: route.URL, Risk: "navigation", Status: status, Evidence: ref, Blocker: blocker}
		}
	}
	c.data.BrowserImport = fmt.Sprintf("%x", sha256.Sum256(b))
	return nil
}

func (c *assessmentController) runOfflineReview(ctx context.Context) error {
	if !c.evidence("browser:assessment-input.json") {
		return fmt.Errorf("fresh browser assessment report required")
	}
	dir := filepath.Dir(c.path)
	if !runSpecialistReviewInDir(ctx, dir) {
		return fmt.Errorf("offline specialist review unavailable or failed")
	}
	path := filepath.Join(dir, "specialist-review.json")
	if !regularBoundedFile(path, 128<<10) {
		return fmt.Errorf("specialist output missing or oversized")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var report struct {
		Schema   int      `json:"schema"`
		Pipeline string   `json:"pipeline"`
		Roles    []string `json:"roles_executed"`
	}
	if json.Unmarshal(b, &report) != nil || report.Schema != 1 || report.Pipeline != "artex-coordinated-offline-v1" || len(report.Roles) < 1 {
		return fmt.Errorf("invalid specialist output")
	}
	c.data.SpecialistImport = fmt.Sprintf("%x", sha256.Sum256(b))
	for _, role := range report.Roles {
		if role != "" {
			c.data.Specialists[role] = assessmentItem{Status: "completed", Evidence: "specialist:specialist-review.json"}
		}
	}
	return nil
}

func (c *assessmentController) save() error {
	c.data.UpdatedAt = time.Now().UTC()
	b, err := json.MarshalIndent(c.data, "", "  ")
	if err != nil {
		return err
	}
	if len(b) > maxAssessmentBytes {
		return fmt.Errorf("assessment checkpoint exceeds size limit")
	}
	if info, err := os.Lstat(c.path); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("unsafe assessment state")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	tmp := c.path + ".tmp"
	if info, err := os.Lstat(tmp); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("unsafe assessment temp file")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(append(b, '\n'))
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp, c.path)
}

func assessmentText(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 400 {
		s = s[:400]
	}
	return s
}

func (c *assessmentController) gaps() []string {
	var gaps []string
	if c.data.Scope == "" {
		gaps = append(gaps, "scope not recorded")
	}
	if len(c.data.Coverage) == 0 {
		gaps = append(gaps, "no surface coverage recorded")
	}
	for key, item := range c.data.Coverage {
		if item.Status == "discovered" || item.Status == "attempted" {
			gaps = append(gaps, "unfinished coverage: "+key)
		}
		if item.Status == "blocked" || item.Status == "skipped" {
			gaps = append(gaps, "coverage gap: "+key+" ("+item.Status+")")
		}
	}
	for key, item := range c.data.Hypotheses {
		if item.Status == "candidate" || item.Status == "testing" {
			gaps = append(gaps, "unresolved hypothesis: "+key)
		}
		if item.Status == "blocked" {
			gaps = append(gaps, "blocked hypothesis: "+key)
		}
		if item.Status == "verified" && c.data.Findings[key].Hypothesis == "" {
			gaps = append(gaps, "unreported verified hypothesis: "+key)
		}
	}
	for key, item := range c.data.Specialists {
		if item.Status == "assigned" {
			gaps = append(gaps, "unfinished specialist: "+key)
		}
	}
	sort.Strings(gaps)
	return gaps
}

func (c *assessmentController) ready() bool {
	if c.data.Stage != "report" || c.data.Outcome == "running" {
		return false
	}
	return true
}

func (c *assessmentController) tool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "assessment_control",
		Description: "Read or update the durable pentest stage, role/route/method coverage, test hypotheses, specialist handoffs and independently checked findings. Call snapshot at start and before reporting. Tool calls alone are not evidence.",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{"snapshot", "tools", "evidence", "import_browser", "review", "scope", "coverage", "hypothesis", "specialist", "finding", "advance", "finish"}},
			"key":    map[string]any{"type": "string"}, "status": map[string]any{"type": "string"}, "description": map[string]any{"type": "string"},
			"query": map[string]any{"type": "string", "description": "tool capability to find"},
			"role":  map[string]any{"type": "string", "description": "account role, or anonymous"}, "method": map[string]any{"type": "string", "description": "HTTP method, or BROWSER for navigation"}, "surface": map[string]any{"type": "string", "description": "exact scoped route or feature"}, "risk": map[string]any{"type": "string", "description": "test family, or auth for login coverage"},
			"evidence": map[string]any{"type": "string"}, "expected": map[string]any{"type": "string"}, "observation": map[string]any{"type": "string"}, "next_action": map[string]any{"type": "string"}, "blocker": map[string]any{"type": "string"},
			"control": map[string]any{"type": "string"}, "recheck": map[string]any{"type": "string"},
		}, "required": []string{"action"}},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var q struct {
				Action      string `json:"action"`
				Key         string `json:"key"`
				Status      string `json:"status"`
				Role        string `json:"role"`
				Method      string `json:"method"`
				Surface     string `json:"surface"`
				Risk        string `json:"risk"`
				Query       string `json:"query"`
				Description string `json:"description"`
				Evidence    string `json:"evidence"`
				Expected    string `json:"expected"`
				Observation string `json:"observation"`
				NextAction  string `json:"next_action"`
				Blocker     string `json:"blocker"`
				Control     string `json:"control"`
				Recheck     string `json:"recheck"`
			}
			if err := json.Unmarshal(in, &q); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if q.Action == "snapshot" {
				gaps := c.gaps()
				if len(gaps) > 50 {
					gaps = gaps[:50]
				}
				counts := map[string]int{}
				for _, item := range c.data.Coverage {
					counts[item.Status]++
				}
				recent := c.data.ObservedOrder
				if len(recent) > 12 {
					recent = recent[len(recent)-12:]
				}
				b, _ := json.Marshal(map[string]any{"stage": c.data.Stage, "outcome": c.data.Outcome, "scope": c.data.Scope, "coverage_status": counts, "hypotheses": len(c.data.Hypotheses), "specialists": len(c.data.Specialists), "findings": len(c.data.Findings), "gaps": gaps, "recent_tool_result_ids": recent})
				return actool.Text(string(b)), nil
			}
			if q.Action == "tools" {
				var matches []assessmentCapability
				query := strings.ToLower(strings.TrimSpace(q.Query))
				for _, t := range c.capabilities {
					if query == "" || strings.Contains(strings.ToLower(t.Name+" "+t.Description), query) {
						matches = append(matches, t)
						if len(matches) == 24 {
							break
						}
					}
				}
				b, _ := json.Marshal(matches)
				return actool.Text(string(b)), nil
			}
			if q.Action == "evidence" {
				var matches []map[string]string
				for i := len(c.data.ObservedOrder) - 1; i >= 0 && len(matches) < 24; i-- {
					id := c.data.ObservedOrder[i]
					name := c.data.Observed[id]
					if q.Query == "" || strings.Contains(strings.ToLower(name), strings.ToLower(q.Query)) {
						matches = append(matches, map[string]string{"ref": "tool:" + id, "tool": name})
					}
				}
				b, _ := json.Marshal(matches)
				return actool.Text(string(b)), nil
			}
			key := assessmentText(q.Key)
			item := assessmentItem{Status: q.Status, Role: assessmentText(q.Role), Method: assessmentText(q.Method), Surface: assessmentText(q.Surface), Risk: assessmentText(q.Risk), Description: assessmentText(q.Description), Evidence: assessmentText(q.Evidence), Expected: assessmentText(q.Expected), Observation: assessmentText(q.Observation), NextAction: assessmentText(q.NextAction), Blocker: assessmentText(q.Blocker)}
			switch q.Action {
			case "import_browser":
				if err := c.importBrowser(); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			case "review":
				if err := c.runOfflineReview(ctx); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			case "scope":
				if q.Evidence == "" {
					return actool.Errorf("scope requires an approved scope reference"), nil
				}
				newScope := assessmentText(q.Evidence)
				if c.data.Scope != "" && c.data.Scope != newScope {
					c.data.Coverage = map[string]assessmentItem{}
					c.data.Hypotheses = map[string]assessmentItem{}
					c.data.Specialists = map[string]assessmentItem{}
					c.data.Findings = map[string]assessmentFinding{}
					c.data.BrowserImport = ""
					c.data.SpecialistImport = ""
					c.data.Observed = map[string]string{}
					c.data.ObservedOrder = nil
					c.data.Stage, c.data.Outcome = "scope", "running"
				}
				c.data.Scope = newScope
			case "coverage", "hypothesis", "specialist":
				if q.Action == "coverage" {
					if item.Role == "" || item.Method == "" || item.Surface == "" || item.Risk == "" {
						return actool.Errorf("coverage requires role, method, surface and risk"), nil
					}
					key = item.Role + "|" + item.Method + "|" + item.Surface + "|" + item.Risk
				}
				if key == "" {
					return actool.Errorf("key required"), nil
				}
				if q.Action == "coverage" && len(c.data.Coverage) >= 2000 && c.data.Coverage[key].Status == "" {
					return actool.Errorf("coverage inventory limit reached"), nil
				}
				if q.Action == "hypothesis" && len(c.data.Hypotheses) >= 300 && c.data.Hypotheses[key].Status == "" {
					return actool.Errorf("hypothesis inventory limit reached"), nil
				}
				if q.Action == "specialist" && len(c.data.Specialists) >= 40 && c.data.Specialists[key].Status == "" {
					return actool.Errorf("specialist inventory limit reached"), nil
				}
				var allowed map[string]bool
				switch q.Action {
				case "coverage":
					allowed = map[string]bool{"discovered": true, "attempted": true, "visited": true, "verified": true, "blocked": true, "skipped": true}
				case "hypothesis":
					allowed = map[string]bool{"candidate": true, "testing": true, "verified": true, "rejected": true, "blocked": true}
				case "specialist":
					allowed = map[string]bool{"assigned": true, "completed": true, "blocked": true}
				}
				if !allowed[item.Status] {
					return actool.Errorf("invalid status"), nil
				}
				if (item.Status == "verified" || item.Status == "visited" || item.Status == "completed" || item.Status == "rejected") && item.Evidence == "" {
					return actool.Errorf("completed status requires evidence reference"), nil
				}
				if (item.Status == "verified" || item.Status == "visited" || item.Status == "completed" || item.Status == "rejected") && !c.evidence(item.Evidence) {
					return actool.Errorf("completed status requires an observed tool result or imported browser report"), nil
				}
				if (item.Status == "blocked" || item.Status == "skipped") && item.Blocker == "" {
					return actool.Errorf("blocked/skipped status requires reason"), nil
				}
				if q.Action == "hypothesis" && (item.Expected == "" || item.NextAction == "") {
					return actool.Errorf("hypothesis requires expected signal and next action"), nil
				}
				if q.Action == "hypothesis" && (item.Status == "verified" || item.Status == "rejected") && item.Observation == "" {
					return actool.Errorf("resolved hypothesis requires an observation"), nil
				}
				switch q.Action {
				case "coverage":
					c.data.Coverage[key] = item
				case "hypothesis":
					c.data.Hypotheses[key] = item
				case "specialist":
					c.data.Specialists[key] = item
				}
			case "finding":
				if key == "" || q.Evidence == "" || q.Control == "" || q.Recheck == "" || q.Evidence == q.Control || q.Evidence == q.Recheck || q.Control == q.Recheck {
					return actool.Errorf("finding needs key, observed evidence, negative control and independent recheck references"), nil
				}
				if c.data.Hypotheses[key].Status != "verified" {
					return actool.Errorf("verify the linked hypothesis first"), nil
				}
				if !c.evidence(q.Evidence) || !c.evidence(q.Control) || !c.evidence(q.Recheck) {
					return actool.Errorf("finding references must identify successful observed tool results"), nil
				}
				c.data.Findings[key] = assessmentFinding{Hypothesis: key, Evidence: assessmentText(q.Evidence), Control: assessmentText(q.Control), Recheck: assessmentText(q.Recheck)}
			case "advance":
				index := -1
				for i, s := range assessmentStages {
					if s == c.data.Stage {
						index = i
						break
					}
				}
				if index < 0 || index == len(assessmentStages)-1 {
					return actool.Errorf("no next stage"), nil
				}
				if c.data.Stage == "scope" && c.data.Scope == "" {
					return actool.Errorf("record scope before mapping"), nil
				}
				if c.data.Stage == "map" && len(c.data.Coverage) == 0 {
					return actool.Errorf("record discovered surfaces before authentication"), nil
				}
				if c.data.Stage == "auth" {
					auth := false
					for _, v := range c.data.Coverage {
						if v.Risk == "auth" && (v.Status == "verified" || v.Status == "blocked") {
							auth = true
							break
						}
					}
					if !auth {
						return actool.Errorf("record verified or blocked test-account authentication before testing"), nil
					}
				}
				if c.data.Stage == "test" && len(c.data.Hypotheses) == 0 {
					return actool.Errorf("record at least one test hypothesis and its expected signal"), nil
				}
				c.data.Stage = assessmentStages[index+1]
			case "finish":
				if c.data.Stage != "report" {
					return actool.Errorf("finish only after report stage"), nil
				}
				for _, gap := range c.gaps() {
					if strings.HasPrefix(gap, "unfinished") || strings.HasPrefix(gap, "unresolved") || strings.HasPrefix(gap, "unreported") || gap == "scope not recorded" || gap == "no surface coverage recorded" {
						return actool.Errorf("unfinished assessment: " + gap), nil
					}
				}
				c.data.Outcome = "complete"
				if len(c.gaps()) > 0 {
					c.data.Outcome = "partial"
				}
			default:
				return actool.Errorf("unknown action"), nil
			}
			if err := c.save(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.Marshal(map[string]any{"stage": c.data.Stage, "outcome": c.data.Outcome, "gaps": c.gaps()})
			return actool.Text(string(b)), nil
		},
	})
}
