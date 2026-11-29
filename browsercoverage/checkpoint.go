// Package browsercoverage reconciles browser checkpoint metadata for goal
// closure, recovery and display. It performs no network requests.
package browsercoverage

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode"
)

type Checkpoint struct {
	Schema           int      `json:"schema"`
	Runner           string   `json:"runner"`
	RunStatus        string   `json:"run_status"`
	GeneratedAtUnix  int64    `json:"generated_at_unix"`
	CoverageComplete bool     `json:"coverage_complete"`
	RolesExpected    []string `json:"roles_expected"`
	Sessions         []struct {
		Role  string `json:"role"`
		State string `json:"state"`
	} `json:"sessions"`
	Routes []struct {
		URL          string `json:"url"`
		RequiresAuth bool   `json:"requires_auth"`
		RoleVisits   map[string]struct {
			Authenticated bool `json:"authenticated"`
		} `json:"role_visits"`
	} `json:"routes"`
	APIEndpoints []struct {
		Method        string   `json:"method"`
		URL           string   `json:"url"`
		PassiveOnly   bool     `json:"passive_only"`
		RolesObserved []string `json:"roles_observed"`
	} `json:"api_endpoints"`
	Gaps          []json.RawMessage `json:"gaps"`
	RequestBudget struct {
		Used int `json:"used"`
	} `json:"request_budget"`
}

// Summary contains no target URLs, role names, credentials or report text.
type Summary struct {
	Fresh              bool           `json:"fresh"`
	Valid              bool           `json:"valid"`
	Complete           bool           `json:"complete"`
	ExpectedRoles      int            `json:"expected_roles"`
	AuthenticatedRoles int            `json:"authenticated_roles"`
	RoutesDiscovered   int            `json:"routes_discovered"`
	RoutesVisited      int            `json:"routes_visited"`
	MissingRoleVisits  int            `json:"missing_role_visits"`
	OutstandingGaps    int            `json:"outstanding_gaps"`
	Issues             map[string]int `json:"issues"`
}

func (c Checkpoint) Validate() error {
	if c.Schema != 1 || c.Runner != "artex-playwright-python-v1" {
		return errors.New("unsupported_browser_checkpoint")
	}
	if c.RunStatus != "finished" && c.RunStatus != "interrupted" && c.RunStatus != "running" {
		return errors.New("invalid_browser_run_status")
	}
	if len(c.RolesExpected) < 1 || len(c.RolesExpected) > 6 || len(c.Sessions) > 6 || len(c.Routes) > 2000 {
		return errors.New("browser_inventory_outside_bounds")
	}
	roles := map[string]bool{}
	for _, role := range c.RolesExpected {
		if role == "" || len([]rune(role)) > 40 || roles[role] {
			return errors.New("invalid_or_duplicate_browser_role")
		}
		for _, r := range role {
			if !unicode.IsLetter(r) && !unicode.IsNumber(r) && r != '_' && r != '-' {
				return errors.New("invalid_browser_role")
			}
		}
		roles[role] = true
	}
	sessions := map[string]bool{}
	for _, s := range c.Sessions {
		if !roles[s.Role] || sessions[s.Role] {
			return errors.New("undeclared_or_duplicate_browser_session")
		}
		sessions[s.Role] = true
		switch s.State {
		case "authenticated", "blocked", "expired", "unknown":
		default:
			return errors.New("invalid_browser_session_state")
		}
	}
	seen := map[string]bool{}
	for _, route := range c.Routes {
		u, err := url.Parse(route.URL)
		if err != nil || len(route.URL) > 4096 || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(route.URL, "\r\n\x00") || seen[route.URL] {
			return errors.New("invalid_or_duplicate_browser_route")
		}
		seen[route.URL] = true
		for role := range route.RoleVisits {
			if !roles[role] {
				return errors.New("undeclared_browser_visit_role")
			}
		}
	}
	if c.RequestBudget.Used < 0 || c.RequestBudget.Used > 10000000 {
		return errors.New("invalid_browser_request_count")
	}
	return nil
}

func (c Checkpoint) Analyze(now time.Time) Summary {
	s := Summary{Issues: map[string]int{}, ExpectedRoles: len(c.RolesExpected), RoutesDiscovered: len(c.Routes)}
	s.Valid = c.Validate() == nil
	if !s.Valid {
		s.Issues["invalid_browser_checkpoint"] = 1
	}
	s.Fresh = c.GeneratedAtUnix >= now.Unix()-86400 && c.GeneratedAtUnix <= now.Unix()+300
	if !s.Fresh {
		s.Issues["stale_browser_checkpoint"] = 1
	}
	if c.RunStatus != "finished" {
		s.Issues["browser_run_not_finished"] = 1
	}
	if !c.CoverageComplete {
		s.Issues["browser_completion_not_declared"] = 1
	}
	expected, auth := map[string]bool{}, map[string]bool{}
	for _, role := range c.RolesExpected {
		if role != "" {
			expected[role] = true
		}
	}
	for _, session := range c.Sessions {
		if expected[session.Role] && session.State == "authenticated" {
			auth[session.Role] = true
		}
	}
	s.AuthenticatedRoles = len(auth)
	if missing := len(expected) - len(auth); missing > 0 {
		s.Issues["browser_roles_unauthenticated"] = missing
	}
	protected := 0
	for _, route := range c.Routes {
		if route.RequiresAuth {
			protected++
		}
		visited := false
		for role := range expected {
			if auth[role] && route.RoleVisits[role].Authenticated {
				visited = true
			} else {
				s.MissingRoleVisits++
			}
		}
		if visited {
			s.RoutesVisited++
		}
	}
	if len(c.Routes) == 0 {
		s.Issues["browser_inventory_empty"] = 1
	}
	if protected == 0 {
		s.Issues["no_protected_browser_routes"] = 1
	}
	if s.MissingRoleVisits > 0 {
		s.Issues["browser_role_visits_missing"] = s.MissingRoleVisits
	}
	if len(c.Gaps) > 0 {
		s.Issues["browser_report_gaps"] = len(c.Gaps)
	}
	// Reported gaps can overlap computed matrix gaps; use the greater count.
	s.OutstandingGaps = max(len(c.Gaps), s.MissingRoleVisits+len(expected)-len(auth))
	if len(s.Issues) > 0 && s.OutstandingGaps == 0 {
		s.OutstandingGaps = 1
	}
	s.Complete = len(s.Issues) == 0
	return s
}

func (c Checkpoint) Complete(now time.Time) error {
	s := c.Analyze(now)
	if !s.Complete {
		return errors.New("browser checkpoint incomplete: refresh valid roles, sessions, route visits and run status")
	}
	return nil
}
