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
	"net/url"
)

// assessmentController is the solo agent's structured, durable work queue.
// The record is an execution plan, not independent proof of a vulnerability.
type assessmentController struct {
	mu              sync.Mutex
	path            string
	data            assessmentState
	capabilities    []assessmentCapability
	recordingFailed bool // current-run capture failure; checkpoint rollback still applies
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
	HistoryOrder     []string                     `json:"history_order,omitempty"`
	SeenToolIDs      map[string]bool              `json:"seen_tool_id_hashes,omitempty"`
	HistoryEvictions uint64                       `json:"history_evictions,omitempty"`
	HistoryDropped   uint64                       `json:"history_dropped_events,omitempty"`
	SignalVersion    int                          `json:"signal_version,omitempty"`
	PendingSignals   map[string]map[string]uint64 `json:"pending_signals,omitempty"`
	Mission          *assessmentMission           `json:"mission,omitempty"`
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
	ObservedDigest   map[string]string            `json:"observed_result_fingerprints,omitempty"`
	InputDigest      map[string]string            `json:"observed_input_fingerprints,omitempty"`
	HypothesisSignal map[string]map[string]bool   `json:"hypothesis_signals,omitempty"`
	BrowserIssues    []string                     `json:"browser_issues,omitempty"`
	BrowserImport    string                       `json:"browser_import,omitempty"`
	SpecialistImport string                       `json:"specialist_import,omitempty"`
}

type assessmentItem struct {
	Revision    uint64 `json:"revision,omitempty"`
	Status      string `json:"status"`
	Role        string `json:"role,omitempty"`
	Method      string `json:"method,omitempty"`
	Surface     string `json:"surface,omitempty"`
	Risk        string `json:"risk,omitempty"`
	Description string `json:"description,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Expected    string `json:"expected,omitempty"`
	Marker      string `json:"marker,omitempty"`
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

type assessmentResumeItem struct {
	Priority   int    `json:"priority"`
	Category   string `json:"category"`
	Key        string `json:"key"`
	Status     string `json:"status"`
	NextAction string `json:"next_action"`
	Blocker    string `json:"blocker,omitempty"`
}

var assessmentStages = []string{"scope", "map", "auth", "test", "verify", "report"}

func openAssessmentController(dir string) (*assessmentController, error) {
	c := &assessmentController{path: filepath.Join(dir, "assessment-state.json")}
	c.data = assessmentState{Schema: 1, SignalVersion: assessmentSignalVersion, PendingSignals: map[string]map[string]uint64{}, Stage: "scope", Outcome: "running", Coverage: map[string]assessmentItem{}, Hypotheses: map[string]assessmentItem{}, Specialists: map[string]assessmentItem{}, Findings: map[string]assessmentFinding{}, Observed: map[string]string{}, ObservedDigest: map[string]string{}, InputDigest: map[string]string{}, HypothesisSignal: map[string]map[string]bool{}}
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
		if c.data.ObservedDigest == nil {
			c.data.ObservedDigest = map[string]string{}
		}
		if c.data.InputDigest == nil {
			c.data.InputDigest = map[string]string{}
		}
		if c.data.HypothesisSignal == nil {
			c.data.HypothesisSignal = map[string]map[string]bool{}
		}
		if c.data.PendingSignals == nil {
			c.data.PendingSignals = map[string]map[string]uint64{}
		}
		c.normalizeHistory()
		// Earlier checkpoints did not retain interrupted-run or missing-role
		// metadata. Recompute those issues before accepting completion credit.
		if c.data.BrowserImport != "" && c.evidence("browser:assessment-input.json") {
			b, err := os.ReadFile(filepath.Join(dir, "assessment-input.json"))
			var report browserCheckpoint
			if err != nil || json.Unmarshal(b, &report) != nil {
				return nil, fmt.Errorf("browser assessment metadata unreadable")
			}
			c.data.BrowserIssues = nil
			for issue := range report.Analyze(time.Now()).Issues {
				c.data.BrowserIssues = append(c.data.BrowserIssues, issue)
			}
			sort.Strings(c.data.BrowserIssues)
			if len(c.data.BrowserIssues) > 0 && c.data.Outcome == "complete" {
				c.data.Outcome = "running"
			}
		}
		if c.data.SignalVersion != assessmentSignalVersion {
			// Older signals cannot establish call ordering or complete output.
			c.data.SignalVersion = assessmentSignalVersion
			c.data.HypothesisSignal = map[string]map[string]bool{}
			c.data.PendingSignals = map[string]map[string]uint64{}
		}
		for key, finding := range c.data.Findings {
			if c.findingError(key, finding) != nil {
				delete(c.data.Findings, key)
				c.data.Outcome = "running"
			}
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
		if c.data.Outcome != "running" {
			for _, gap := range c.missionGaps() {
				if assessmentBlockingGap(gap) {
					c.data.Outcome = "running"
					if err := c.save(); err != nil {
						return nil, err
					}
					break
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return c, nil
}

// observe records tool input/result fingerprints and compares successful output
// against predeclared markers. Raw arguments and tool output are never persisted.
func (c *assessmentController) observe(a db.Activity) (err error) {
	if (a.Kind != "tool_result" && a.Kind != "tool_use") || a.ToolUseID == "" || a.Tool == "assessment_control" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.data.Observed[a.ToolUseID]; exists {
		return nil
	}
	_, pendingCall := c.data.PendingSignals[a.ToolUseID]
	seen := c.data.SeenToolIDs[assessmentToolIDHash(a.ToolUseID)]
	if seen && (a.Kind == "tool_use" || !pendingCall) {
		return nil
	}

	before := cloneAssessmentState(c.data)
	defer func() {
		if err != nil {
			c.data = before
			c.recordingFailed = true
		}
	}()
	if a.Kind == "tool_use" {
		if !c.admitHistory(a.ToolUseID) {
			return c.save()
		}
		input := a.Detail
		if len(input) > 1<<20 {
			input = input[:1<<20]
		}
		c.data.InputDigest[a.ToolUseID] = fmt.Sprintf("%x", sha256.Sum256([]byte(input)))
		pending := map[string]uint64{}
		for key, h := range c.data.Hypotheses {
			if h.Marker != "" && h.Revision > 0 && (h.Status == "candidate" || h.Status == "testing" || h.Status == "verified") {
				pending[key] = h.Revision
			}
		}
		c.data.PendingSignals[a.ToolUseID] = pending
		return c.save()
	}
	if !pendingCall && !c.admitHistory(a.ToolUseID) {
		return c.save()
	}
	pending := c.data.PendingSignals[a.ToolUseID]
	delete(c.data.PendingSignals, a.ToolUseID)
	if a.IsError {
		return c.save()
	}
	c.data.ObservedOrder = append(c.data.ObservedOrder, a.ToolUseID)
	c.data.Observed[a.ToolUseID] = a.Tool
	detail := a.Detail
	complete := detail != "" && len(detail) <= 1<<20
	if len(detail) > 1<<20 {
		detail = detail[:1<<20]
	}
	c.data.ObservedDigest[a.ToolUseID] = fmt.Sprintf("%x", sha256.Sum256([]byte(detail)))
	// An empty or truncated output is unknown, never a negative control.
	if complete {
		for key, revision := range pending {
			h := c.data.Hypotheses[key]
			if h.Revision != revision || h.Marker == "" {
				continue
			}
			if c.data.HypothesisSignal[key] == nil {
				c.data.HypothesisSignal[key] = map[string]bool{}
			}
			c.data.HypothesisSignal[key][a.ToolUseID] = strings.Contains(detail, h.Marker)
		}
	}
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
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != c.data.SpecialistImport {
			return false
		}
		var report struct {
			InputsSHA256 struct {
				Assessment string `json:"assessment"`
			} `json:"inputs_sha256"`
		}
		return c.evidence("browser:assessment-input.json") && json.Unmarshal(b, &report) == nil && report.InputsSHA256.Assessment == c.data.BrowserImport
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
	if err := report.Validate(); err != nil {
		return err
	}
	summary := report.Analyze(time.Now())
	if !summary.Fresh {
		return fmt.Errorf("stale browser assessment report")
	}
	apiInventory := map[string]assessmentItem{}
	expectedRoles := map[string]bool{}
	for _, role := range report.RolesExpected {
		expectedRoles[role] = true
	}
	if len(report.APIEndpoints) > 160 {
		return fmt.Errorf("browser API inventory exceeds limit")
	}
	for _, endpoint := range report.APIEndpoints {
		if !endpoint.PassiveOnly {
			continue
		}
		switch endpoint.Method {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		default:
			continue
		}
		u, err := url.Parse(endpoint.URL)
		if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(endpoint.URL) > 4096 {
			continue
		}
		for _, role := range endpoint.RolesObserved {
			if !expectedRoles[role] {
				continue
			}
			key := role + "|" + endpoint.Method + "|" + endpoint.URL + "|api"
			apiInventory[key] = assessmentItem{Role: role, Method: endpoint.Method, Surface: endpoint.URL, Risk: "api", Status: "discovered", Evidence: "browser:assessment-input.json", NextAction: "Inspect the observed endpoint and create an authorized test hypothesis; passive observation does not establish test coverage."}
		}
	}
	other := 0
	for _, item := range c.data.Coverage {
		if item.Evidence != "browser:assessment-input.json" {
			other++
		}
	}
	if other+len(report.RolesExpected)*(len(report.Routes)+1)+len(apiInventory) > 2000 {
		return fmt.Errorf("browser import exceeds coverage inventory limit")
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
	authenticated := map[string]bool{}
	for _, session := range report.Sessions {
		authenticated[session.Role] = session.State == "authenticated"
	}
	for _, role := range report.RolesExpected {
		status, blocker := "blocked", "login missing or unverified"
		if authenticated[role] {
			status, blocker = "verified", ""
		}
		key := role + "|BROWSER|login|auth"
		c.data.Coverage[key] = assessmentItem{Role: role, Method: "BROWSER", Surface: "login", Risk: "auth", Status: status, Evidence: ref, Blocker: blocker, NextAction: "Establish this role and verify its authenticated marker before visiting protected routes."}
	}

	for _, route := range report.Routes {
		if route.URL == "" {
			continue
		}
		for _, role := range report.RolesExpected {
			status, blocker := "discovered", ""
			if visit, ok := route.RoleVisits[role]; ok && visit.Authenticated && authenticated[role] {
				status = "visited"
			} else if !authenticated[role] {
				status, blocker = "blocked", "role authentication unavailable"
			}
			key := role + "|BROWSER|" + route.URL + "|navigation"
			c.data.Coverage[key] = assessmentItem{Role: role, Method: "BROWSER", Surface: route.URL, Risk: "navigation", Status: status, Evidence: ref, Blocker: blocker, NextAction: "Visit this route with the declared role and refresh the browser checkpoint."}
		}
	}
	for key, item := range apiInventory {
		// An independent test record takes precedence over passive rediscovery.
		if _, exists := c.data.Coverage[key]; !exists {
			c.data.Coverage[key] = item
		}
	}
	c.data.BrowserIssues = nil
	for code := range summary.Issues {
		c.data.BrowserIssues = append(c.data.BrowserIssues, code)
	}
	sort.Strings(c.data.BrowserIssues)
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
		Schema         int      `json:"schema"`
		Pipeline       string   `json:"pipeline"`
		PipelineSchema int      `json:"pipeline_schema"`
		Roles          []string `json:"roles_executed"`
		InputsSHA256   struct {
			Assessment string `json:"assessment"`
		} `json:"inputs_sha256"`
	}
	assessmentPath := filepath.Join(dir, "assessment-input.json")
	var assessmentBytes []byte
	var assessmentErr error
	if !regularBoundedFile(assessmentPath, 4<<20) {
		assessmentErr = fmt.Errorf("assessment input missing or unsafe")
	} else {
		assessmentBytes, assessmentErr = os.ReadFile(assessmentPath)
	}
	assessmentDigest := ""
	if assessmentErr == nil {
		assessmentDigest = fmt.Sprintf("%x", sha256.Sum256(assessmentBytes))
	}
	if json.Unmarshal(b, &report) != nil || assessmentErr != nil || report.Schema != 1 || report.Pipeline != "artex-coordinated-offline-v1" || report.PipelineSchema != 2 || report.InputsSHA256.Assessment != assessmentDigest || assessmentDigest != c.data.BrowserImport || len(report.Roles) < 1 {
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
	pins := c.pinnedHistory()
	for len(b) > maxAssessmentBytes {
		if !c.evictHistory(pins) {
			return fmt.Errorf("assessment checkpoint exceeds size limit with protected evidence")
		}
		b, err = json.MarshalIndent(c.data, "", "  ")
		if err != nil {
			return err
		}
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
	validEvidence := c.evidenceCache()
	gaps := c.missionGaps()
	if c.recordingFailed {
		gaps = append(gaps, "unresolved observation persistence: a tool event could not be saved in this run")
	}
	if c.data.HistoryDropped > 0 {
		gaps = append(gaps, "evidence history gap: observations were dropped at capacity")
	}
	for _, issue := range c.data.BrowserIssues {
		gaps = append(gaps, "browser coverage gap: "+issue)
	}
	if c.data.Scope == "" {
		gaps = append(gaps, "scope not recorded")
	}
	if len(c.data.Coverage) == 0 {
		gaps = append(gaps, "no surface coverage recorded")
	}
	for key, item := range c.data.Coverage {
		if (item.Status == "visited" || item.Status == "verified") && !validEvidence(item.Evidence) {
			gaps = append(gaps, "unresolved coverage evidence: "+key)
		}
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
		if item.Status == "verified" && c.findingError(key, c.data.Findings[key]) != nil {
			gaps = append(gaps, "unreported verified hypothesis: "+key)
		}
	}
	for key, item := range c.data.Specialists {
		if item.Status == "completed" && !validEvidence(item.Evidence) {
			gaps = append(gaps, "unresolved specialist evidence: "+key)
		}
		if item.Status == "assigned" {
			gaps = append(gaps, "unfinished specialist: "+key)
		} else if item.Status == "blocked" {
			gaps = append(gaps, "blocked specialist: "+key)
		}
	}
	sort.Strings(gaps)
	return gaps
}

// resumeQueue converts durable assessment state into deterministic, actionable
// work so a later turn can continue without rebuilding its own checklist.
func (c *assessmentController) resumeQueue() []assessmentResumeItem {
	validEvidence := c.evidenceCache()
	queue := c.missionWork()
	if c.recordingFailed {
		queue = append(queue, assessmentResumeItem{Priority: 0, Category: "history", Key: "persistence", Status: "blocked", NextAction: "Resolve the checkpoint write error and review the incomplete run before resuming from the last durable checkpoint.", Blocker: "tool event persistence failed during this run"})
	}
	if c.data.HistoryDropped > 0 {
		queue = append(queue, assessmentResumeItem{Priority: 0, Category: "history", Key: "capacity", Status: "blocked", NextAction: "Preserve the checkpoint and report a partial outcome. Review evidence retention before continuing in a new scoped assessment.", Blocker: "history capacity prevented observation capture"})
	}
	add := func(priority int, category, key, status, next, blocker string) {
		if next == "" {
			switch status {
			case "blocked", "skipped":
				next = "Resolve the blocker if possible; otherwise record the limitation and continue other in-scope work."
			case "verified":
				next = "Attach evidence, negative control, and independent recheck to the finding record."
			default:
				next = "Resume this item from its current status and update its evidence or blocker."
			}
		}
		queue = append(queue, assessmentResumeItem{Priority: priority, Category: category, Key: key, Status: status, NextAction: next, Blocker: blocker})
	}
	for _, issue := range c.data.BrowserIssues {
		add(2, "browser", "checkpoint:"+issue, "incomplete", "Resolve the browser checkpoint issue and import a refreshed report.", issue)
	}
	if c.data.Scope == "" {
		add(0, "scope", "approved_scope", "missing", "Record the approved target and rules reference before making requests.", "")
	}
	if len(c.data.Coverage) == 0 {
		add(1, "coverage", "surface_inventory", "missing", "Map the approved target and record discovered routes and roles before testing.", "")
	}
	for key, item := range c.data.Coverage {
		if (item.Status == "visited" || item.Status == "verified") && !validEvidence(item.Evidence) {
			add(1, "coverage", key, "stale", "Refresh or reimport the evidence for this route before completing the assessment.", "evidence changed or expired")
			continue
		}
		switch item.Status {
		case "discovered", "attempted":
			add(1, "coverage", key, item.Status, item.NextAction, item.Blocker)
		case "blocked", "skipped":
			add(3, "coverage", key, item.Status, item.NextAction, item.Blocker)
		}
	}
	for key, item := range c.data.Hypotheses {
		switch item.Status {
		case "candidate", "testing":
			add(1, "hypothesis", key, item.Status, item.NextAction, item.Blocker)
		case "blocked":
			add(3, "hypothesis", key, item.Status, item.NextAction, item.Blocker)
		case "verified":
			if c.findingError(key, c.data.Findings[key]) != nil {
				add(0, "finding", key, "unreported", "Record the marker-positive evidence, distinct negative control, and independent recheck.", "")
			}
		}
	}
	for key, item := range c.data.Specialists {
		if item.Status == "completed" && !validEvidence(item.Evidence) {
			add(1, "specialist", key, "stale", "Refresh the browser checkpoint and rerun its specialist review.", "evidence changed or expired")
			continue
		}
		if item.Status == "assigned" {
			add(2, "specialist", key, item.Status, item.NextAction, item.Blocker)
		} else if item.Status == "blocked" {
			add(3, "specialist", key, item.Status, item.NextAction, item.Blocker)
		}
	}
	sort.Slice(queue, func(i, j int) bool {
		if queue[i].Priority != queue[j].Priority {
			return queue[i].Priority < queue[j].Priority
		}
		if queue[i].Category != queue[j].Category {
			return queue[i].Category < queue[j].Category
		}
		return queue[i].Key < queue[j].Key
	})
	return queue
}

func (c *assessmentController) ready() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.data.Stage != "report" || (c.data.Outcome != "complete" && c.data.Outcome != "partial") {
		return false
	}
	gaps := c.gaps()
	for _, gap := range gaps {
		if assessmentBlockingGap(gap) {
			return false
		}
	}
	return c.data.Outcome == "partial" || len(gaps) == 0
}

func (c *assessmentController) tool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "assessment_control",
		Description: "Read or update the durable pentest stage, role/route/method coverage, test hypotheses, specialist handoffs and independently checked findings. Call snapshot at start and before reporting. Tool calls alone are not evidence.",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"action":          map[string]any{"type": "string", "enum": []string{"snapshot", "resume", "tools", "evidence", "import_browser", "review", "scope", "mission", "coverage", "hypothesis", "specialist", "finding", "advance", "finish"}},
			"roles":           map[string]any{"type": "array", "maxItems": 6, "items": map[string]any{"type": "string"}},
			"require_browser": map[string]any{"type": "boolean"},
			"requirements":    map[string]any{"type": "array", "maxItems": 250, "items": map[string]any{"type": "object", "properties": map[string]any{"role": map[string]any{"type": "string"}, "method": map[string]any{"type": "string"}, "surface": map[string]any{"type": "string"}, "risk": map[string]any{"type": "string"}}, "required": []string{"role", "method", "surface", "risk"}}},
			"key":             map[string]any{"type": "string"}, "status": map[string]any{"type": "string"}, "description": map[string]any{"type": "string"},
			"offset": map[string]any{"type": "integer", "minimum": 0}, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 100}, "category": map[string]any{"type": "string", "enum": []string{"scope", "coverage", "hypothesis", "finding", "specialist", "browser", "mission", "history"}},
			"query": map[string]any{"type": "string", "description": "tool capability to find"},
			"role":  map[string]any{"type": "string", "description": "account role, or anonymous"}, "method": map[string]any{"type": "string", "description": "HTTP method, or BROWSER for navigation"}, "surface": map[string]any{"type": "string", "description": "exact scoped route or feature"}, "risk": map[string]any{"type": "string", "description": "test family, or auth for login coverage"},
			"evidence": map[string]any{"type": "string"}, "expected": map[string]any{"type": "string"}, "marker": map[string]any{"type": "string", "description": "Exact 4-80 character test marker declared before sending requests; controller checks evidence and recheck contain it and negative control does not"}, "observation": map[string]any{"type": "string"}, "next_action": map[string]any{"type": "string"}, "blocker": map[string]any{"type": "string"},
			"control": map[string]any{"type": "string"}, "recheck": map[string]any{"type": "string"},
		}, "required": []string{"action"}},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var q struct {
				Roles          []string                `json:"roles"`
				Requirements   []assessmentRequirement `json:"requirements"`
				RequireBrowser bool                    `json:"require_browser"`
				Action         string                  `json:"action"`
				Offset         int                     `json:"offset"`
				Limit          int                     `json:"limit"`
				Category       string                  `json:"category"`
				Key            string                  `json:"key"`
				Status         string                  `json:"status"`
				Role           string                  `json:"role"`
				Method         string                  `json:"method"`
				Surface        string                  `json:"surface"`
				Risk           string                  `json:"risk"`
				Query          string                  `json:"query"`
				Description    string                  `json:"description"`
				Evidence       string                  `json:"evidence"`
				Expected       string                  `json:"expected"`
				Marker         string                  `json:"marker"`
				Observation    string                  `json:"observation"`
				NextAction     string                  `json:"next_action"`
				Blocker        string                  `json:"blocker"`
				Control        string                  `json:"control"`
				Recheck        string                  `json:"recheck"`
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
				queue := c.resumeQueue()
				queueCount := len(queue)
				if queueCount > 100 {
					queue = queue[:100]
				}
				b, _ := json.Marshal(map[string]any{"stage": c.data.Stage, "outcome": c.data.Outcome, "scope": c.data.Scope, "mission": c.data.Mission, "history": c.historySummary(), "coverage_status": counts, "hypotheses": len(c.data.Hypotheses), "specialists": len(c.data.Specialists), "findings": len(c.data.Findings), "gaps": gaps, "resume_queue_total": queueCount, "resume_queue": queue, "recent_tool_result_ids": recent})
				return actool.Text(string(b)), nil
			}
			if q.Action == "resume" {
				if q.Offset < 0 || q.Limit < 0 || q.Limit > 100 {
					return actool.Errorf("resume requires offset >= 0 and limit between 1 and 100"), nil
				}
				limit := q.Limit
				if limit == 0 {
					limit = 50
				}
				queue := []assessmentResumeItem{}
				for _, item := range c.resumeQueue() {
					if (q.Category == "" || item.Category == q.Category) && (q.Status == "" || item.Status == q.Status) {
						queue = append(queue, item)
					}
				}
				total := len(queue)
				start := min(q.Offset, total)
				end := start + min(limit, total-start)
				var next any
				if end < total {
					next = end
				}
				b, _ := json.Marshal(map[string]any{"total": total, "offset": start, "next_offset": next, "items": queue[start:end]})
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
				var matches []map[string]any
				var signals map[string]bool
				if q.Key != "" {
					signals = c.data.HypothesisSignal[assessmentText(q.Key)]
				}
				ids := []string{}
				prefer := func(ref string) {
					if strings.HasPrefix(ref, "tool:") {
						ids = append(ids, strings.TrimPrefix(ref, "tool:"))
					}
				}
				key := assessmentText(q.Key)
				if key != "" {
					prefer(c.data.Hypotheses[key].Evidence)
					prefer(c.data.Coverage[key].Evidence)
					prefer(c.data.Specialists[key].Evidence)
					f := c.data.Findings[key]
					prefer(f.Evidence)
					prefer(f.Control)
					prefer(f.Recheck)
				}
				for i := len(c.data.ObservedOrder) - 1; i >= 0; i-- {
					ids = append(ids, c.data.ObservedOrder[i])
				}
				seen := map[string]bool{}
				pins := c.pinnedHistory()
				for _, id := range ids {
					if len(matches) >= 24 {
						break
					}
					if seen[id] {
						continue
					}
					seen[id] = true
					name := c.data.Observed[id]
					if name == "" {
						continue
					}
					if q.Query == "" || strings.Contains(strings.ToLower(name), strings.ToLower(q.Query)) {
						entry := map[string]any{"ref": "tool:" + id, "tool": name, "pinned": pins[id]}
						if signals != nil {
							matched, exists := signals[id]
							if exists {
								entry["marker_match"] = matched
							}
						}
						if digest := c.data.ObservedDigest[id]; digest != "" {
							entry["result_fingerprint_sha256_1m"] = digest
						}
						if digest := c.data.InputDigest[id]; digest != "" {
							entry["input_fingerprint_sha256_1m"] = digest
						}
						matches = append(matches, entry)
					}
				}
				b, _ := json.Marshal(matches)
				return actool.Text(string(b)), nil
			}
			before := cloneAssessmentState(c.data)
			committed := false
			defer func() {
				if !committed {
					c.data = before
				}
			}()
			key := assessmentText(q.Key)
			item := assessmentItem{Status: q.Status, Role: assessmentText(q.Role), Method: assessmentText(q.Method), Surface: assessmentText(q.Surface), Risk: assessmentText(q.Risk), Description: assessmentText(q.Description), Evidence: assessmentText(q.Evidence), Expected: assessmentText(q.Expected), Marker: assessmentText(q.Marker), Observation: assessmentText(q.Observation), NextAction: assessmentText(q.NextAction), Blocker: assessmentText(q.Blocker)}
			switch q.Action {
			case "import_browser":
				if err := c.importBrowser(); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			case "review":
				if err := c.runOfflineReview(ctx); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			case "mission":
				if err := c.mergeMission(q.Roles, q.Requirements, q.RequireBrowser); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			case "scope":
				newScope := strings.TrimSpace(q.Evidence)
				if newScope == "" || len(newScope) > 400 {
					return actool.Errorf("scope requires a nonempty approved scope reference of at most 400 bytes"), nil
				}
				if c.data.Scope != "" && c.data.Scope != newScope {
					c.data.Mission = nil
					c.data.Coverage = map[string]assessmentItem{}
					c.data.Hypotheses = map[string]assessmentItem{}
					c.data.Specialists = map[string]assessmentItem{}
					c.data.Findings = map[string]assessmentFinding{}
					c.data.BrowserImport = ""
					c.data.BrowserIssues = nil
					c.data.SpecialistImport = ""
					c.data.Observed = map[string]string{}
					c.data.ObservedOrder = nil
					c.data.HistoryOrder = nil
					c.data.SeenToolIDs = map[string]bool{}
					c.data.HistoryEvictions = 0
					c.data.HistoryDropped = 0
					c.data.ObservedDigest = map[string]string{}
					c.data.InputDigest = map[string]string{}
					c.data.HypothesisSignal = map[string]map[string]bool{}
					c.data.PendingSignals = map[string]map[string]uint64{}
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
				if q.Action == "hypothesis" {
					prior := c.data.Hypotheses[key]
					if item.Marker == "" {
						item.Marker = prior.Marker
					}
					item.Revision = prior.Revision
					if item.Revision == 0 || prior.Marker != item.Marker || prior.Expected != item.Expected {
						item.Revision++
						delete(c.data.HypothesisSignal, key)
						delete(c.data.Findings, key)
					}
					if item.Status != "verified" {
						delete(c.data.Findings, key)
					}
				}
				if q.Action == "hypothesis" && item.Marker != "" {
					if len(item.Marker) < 4 || len(item.Marker) > 80 || strings.ContainsAny(item.Marker, "\r\n\x00") {
						return actool.Errorf("marker must be 4-80 characters without line breaks or NUL"), nil
					}
					prior := c.data.Hypotheses[key]
					if prior.Marker != item.Marker {
						c.data.HypothesisSignal[key] = map[string]bool{}
					}
				} else if q.Action == "hypothesis" && item.Status != "blocked" && item.Status != "rejected" {
					return actool.Errorf("active hypothesis requires an exact marker so evidence can be checked against its control"), nil
				}
				if q.Action == "hypothesis" && (item.Status == "verified" || item.Status == "rejected") && item.Observation == "" {
					return actool.Errorf("resolved hypothesis requires an observation"), nil
				}
				if q.Action == "hypothesis" && item.Status == "verified" && !c.signalMatches(key, item.Evidence, true) {
					return actool.Errorf("verified hypothesis requires a complete result from a call started after marker registration"), nil
				}
				if q.Action == "hypothesis" && item.Status == "rejected" && item.Marker != "" && !c.signalMatches(key, item.Evidence, false) {
					return actool.Errorf("rejected hypothesis requires a recorded negative signal; missing or incomplete output is unknown"), nil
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
				finding := assessmentFinding{Hypothesis: key, Evidence: assessmentText(q.Evidence), Control: assessmentText(q.Control), Recheck: assessmentText(q.Recheck)}
				if err := c.findingError(key, finding); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				c.data.Findings[key] = finding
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
					if c.data.Mission == nil {
						return actool.Errorf("declare mission roles before testing"), nil
					}
					for _, work := range c.missionWork() {
						if strings.HasPrefix(work.Key, "role:") && work.Status != "blocked" {
							return actool.Errorf("record verified or explicitly blocked authentication for every required role before testing"), nil
						}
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
					if assessmentBlockingGap(gap) {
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
			if q.Action != "finish" {
				c.data.Outcome = "running"
			}
			if err := c.save(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			committed = true
			b, _ := json.Marshal(map[string]any{"stage": c.data.Stage, "outcome": c.data.Outcome, "gaps": c.gaps()})
			return actool.Text(string(b)), nil
		},
	})
}
