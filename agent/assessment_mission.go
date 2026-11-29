package agent

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// A mission is a durable execution contract, not authorization to access a
// target. Requirements accumulate within a scope so imports cannot silently
// shrink the denominator used for completion.
type assessmentMission struct {
	Schema         int                     `json:"schema"`
	Scope          string                  `json:"scope"`
	Roles          []string                `json:"roles"`
	Requirements   []assessmentRequirement `json:"requirements"`
	RequireBrowser bool                    `json:"require_browser"`
}

type assessmentRequirement struct {
	Role    string `json:"role"`
	Method  string `json:"method"`
	Surface string `json:"surface"`
	Risk    string `json:"risk"`
}

func (r assessmentRequirement) key() string {
	return r.Role + "|" + r.Method + "|" + r.Surface + "|" + r.Risk
}

func (c *assessmentController) mergeMission(roles []string, requirements []assessmentRequirement, browser bool) error {
	if len(roles) > 6 || len(requirements) > 250 {
		return fmt.Errorf("mission input exceeds role or requirement limits")
	}
	if c.data.Scope == "" {
		return fmt.Errorf("record approved scope before mission requirements")
	}
	m := assessmentMission{Schema: 1, Scope: c.data.Scope}
	if c.data.Mission != nil {
		m = *c.data.Mission
	}
	if m.Scope != c.data.Scope || m.Schema != 1 {
		return fmt.Errorf("mission scope or schema mismatch")
	}
	roleSet := map[string]bool{}
	for _, role := range append(append([]string{}, m.Roles...), roles...) {
		if role == "" || len([]rune(role)) > 40 {
			return fmt.Errorf("mission role must be 1-40 letters, numbers, underscores or hyphens")
		}
		for _, r := range role {
			if !unicode.IsLetter(r) && !unicode.IsNumber(r) && r != '_' && r != '-' {
				return fmt.Errorf("invalid mission role")
			}
		}
		roleSet[role] = true
	}
	if len(roleSet) < 1 || len(roleSet) > 6 {
		return fmt.Errorf("mission requires 1-6 roles; use anonymous for an unauthenticated assessment")
	}
	rows := map[string]assessmentRequirement{}
	for _, row := range append(append([]assessmentRequirement{}, m.Requirements...), requirements...) {
		if !roleSet[row.Role] {
			return fmt.Errorf("requirement role must be declared in the mission")
		}
		switch row.Method {
		case "BROWSER", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		default:
			return fmt.Errorf("unsupported mission method")
		}
		if row.Surface == "" || len(row.Surface) > 400 || row.Risk == "" || len(row.Risk) > 80 || strings.ContainsAny(row.Surface+row.Risk, "\r\n\x00|") {
			return fmt.Errorf("mission surface and risk must be bounded, nonempty identifiers")
		}
		rows[row.key()] = row
	}
	if len(rows) < 1 || len(rows) > 250 {
		return fmt.Errorf("mission requires 1-250 distinct requirements")
	}
	m.Roles = nil
	for role := range roleSet {
		m.Roles = append(m.Roles, role)
	}
	sort.Strings(m.Roles)
	m.Requirements = nil
	for _, row := range rows {
		m.Requirements = append(m.Requirements, row)
	}
	sort.Slice(m.Requirements, func(i, j int) bool { return m.Requirements[i].key() < m.Requirements[j].key() })
	m.RequireBrowser = m.RequireBrowser || browser
	c.data.Mission = &m
	return nil
}

func (c *assessmentController) missionWork() []assessmentResumeItem {
	queue := []assessmentResumeItem{}
	add := func(key, status, next, blocker string) {
		queue = append(queue, assessmentResumeItem{Priority: 0, Category: "mission", Key: key, Status: status, NextAction: next, Blocker: blocker})
	}
	m := c.data.Mission
	if m == nil {
		add("requirements", "missing", "Declare the mission roles and required role/method/surface/risk combinations from the requested assessment.", "")
		return queue
	}
	if m.Scope != c.data.Scope || m.Schema != 1 || len(m.Roles) == 0 || len(m.Requirements) == 0 {
		add("requirements", "missing", "Reconcile mission requirements with the current approved scope.", "mission invalid")
		return queue
	}
	validEvidence := c.evidenceCache()
	for _, role := range m.Roles {
		if role == "anonymous" {
			continue
		}
		verified, blocked := false, false
		for _, item := range c.data.Coverage {
			if item.Role != role || item.Risk != "auth" {
				continue
			}
			if item.Status == "verified" && validEvidence(item.Evidence) {
				verified = true
			}
			if item.Status == "blocked" && item.Blocker != "" {
				blocked = true
			}
		}
		if !verified {
			status, reason := "missing", ""
			if blocked {
				status, reason = "blocked", "role authentication blocked"
			}
			add("role:"+role, status, "Establish this role and record verified authentication or its explicit blocker.", reason)
		}
	}
	for _, r := range m.Requirements {
		item := c.data.Coverage[r.key()]
		done := item.Status == "verified" || (r.Risk == "navigation" && item.Status == "visited")
		if done && validEvidence(item.Evidence) {
			continue
		}
		status, reason := "missing", ""
		if (item.Status == "blocked" || item.Status == "skipped") && item.Blocker != "" {
			status, reason = "blocked", item.Blocker
		}
		if done {
			status, reason = "stale", "required evidence changed or expired"
		}
		add("surface:"+r.key(), status, "Complete the required test or record why this exact requirement is blocked.", reason)
	}
	if m.RequireBrowser && !validEvidence("browser:assessment-input.json") {
		add("browser_checkpoint", "missing", "Run and import the browser checkpoint required by this mission.", "")
	}
	return queue
}

func (c *assessmentController) missionGaps() []string {
	var gaps []string
	for _, item := range c.missionWork() {
		prefix := "unfinished mission requirement: "
		if item.Status == "blocked" {
			prefix = "blocked mission requirement: "
		}
		gaps = append(gaps, prefix+item.Key)
	}
	return gaps
}
