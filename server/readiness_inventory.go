package server

import (
	"context"
	"net/http"
	"runtime"
	"strings"
	"time"
)

const readinessDetailTimeout = time.Second

type readinessComponent struct {
	State      string `json:"state"`
	Evidence   string `json:"evidence"`
	Count      int    `json:"count,omitempty"`
	Configured bool   `json:"configured,omitempty"`
	Enabled    bool   `json:"enabled,omitempty"`
	Running    bool   `json:"running,omitempty"`
}

type readinessInventory struct {
	CheckedAt time.Time          `json:"checked_at"`
	Service   readinessComponent `json:"service"`
	Database  readinessComponent `json:"database"`
	LLM       readinessComponent `json:"llm"`
	Skills    readinessComponent `json:"skills"`
	MCP       struct {
		State               string `json:"state"`
		Evidence            string `json:"evidence"`
		Count               int    `json:"count,omitempty"`
		Configured          bool   `json:"configured,omitempty"`
		Enabled             bool   `json:"enabled,omitempty"`
		EnabledCount        int    `json:"enabled_count"`
		LastConnectedOK     int    `json:"last_connected_ok"`
		LastConnectedFailed int    `json:"last_connected_failed"`
		NeverChecked        int    `json:"never_checked"`
		EnabledWithTools    int    `json:"enabled_with_cached_tools"`
	} `json:"mcp"`
	TrafficCapture readinessComponent `json:"traffic_capture"`
	SharedBrowser  readinessComponent `json:"shared_browser"`
	Isolation      readinessComponent `json:"agent_isolation"`
}

// readinessInventoryHandler gives the authenticated operator a safe view of
// configured and currently observed capabilities. It does not probe model APIs
// or launch MCP processes; those actions could consume credits or execute
// configured commands. MCP fields describe only the latest stored results.
func (s *Server) readinessInventoryHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	out := readinessInventory{
		CheckedAt: time.Now().UTC(),
		Service:   readinessComponent{State: "running", Evidence: "http_handler"},
	}

	if s.m == nil || s.m.PG() == nil {
		out.Database = readinessComponent{State: "not_configured", Evidence: "database_handle"}
		out.MCP.State, out.MCP.Evidence = "unavailable", "database_handle"
	} else {
		dbReady := s.readyPG.check(r.Context(), func(ctx context.Context) error {
			return s.m.PG().PingContext(ctx)
		})
		if dbReady {
			out.Database = readinessComponent{State: "ready", Evidence: "bounded_ping"}
			ctx, cancel := context.WithTimeout(r.Context(), readinessDetailTimeout)
			mcp, err := s.m.PG().MCPReadiness(ctx)
			cancel()
			if err != nil {
				out.MCP.State, out.MCP.Evidence = "unavailable", "aggregate_query_failed"
			} else {
				state := "configured"
				if mcp.Configured == 0 {
					state = "not_configured"
				} else if mcp.Enabled == 0 {
					state = "disabled"
				} else if mcp.LastConnectedFailed > 0 {
					state = "needs_attention"
				} else if mcp.NeverChecked > 0 {
					state = "not_checked"
				}
				out.MCP.State, out.MCP.Evidence = state, "last_connection_observation"
				out.MCP.Count, out.MCP.Configured = mcp.Configured, mcp.Configured > 0
				out.MCP.Enabled, out.MCP.EnabledCount = mcp.Enabled > 0, mcp.Enabled
				out.MCP.LastConnectedOK = mcp.LastConnectedOK
				out.MCP.LastConnectedFailed = mcp.LastConnectedFailed
				out.MCP.NeverChecked = mcp.NeverChecked
				out.MCP.EnabledWithTools = mcp.EnabledWithTools
			}
		} else {
			out.Database = readinessComponent{State: "unavailable", Evidence: "bounded_ping"}
			out.MCP.State, out.MCP.Evidence = "unavailable", "database_unavailable"
		}
	}

	if s.engine != nil && s.engine.Ready() {
		out.LLM = readinessComponent{State: "configured", Evidence: "active_global_profile_configuration", Configured: true}
	} else {
		out.LLM = readinessComponent{State: "not_configured", Evidence: "active_global_profile_configuration"}
	}

	if strings.TrimSpace(s.skillDir) == "" {
		out.Skills = readinessComponent{State: "unavailable", Evidence: "confined_skill_load"}
	} else {
		registry, err := loadSkillsConfined(s.skillDir)
		if err != nil || registry == nil {
			out.Skills = readinessComponent{State: "unavailable", Evidence: "confined_skill_load"}
		} else {
			count := len(registry.List())
			state := "available"
			if count == 0 {
				state = "empty"
			}
			out.Skills = readinessComponent{State: state, Evidence: "confined_skill_load", Count: count, Configured: count > 0}
		}
	}

	if s.m == nil || s.m.Traffic() == nil {
		out.TrafficCapture = readinessComponent{State: "unavailable", Evidence: "proxy_instance"}
	} else if s.m.TrafficEnabled() {
		out.TrafficCapture = readinessComponent{State: "enabled", Evidence: "capture_setting_and_proxy_instance", Enabled: true, Configured: true}
	} else {
		out.TrafficCapture = readinessComponent{State: "disabled", Evidence: "capture_setting", Configured: true}
	}

	if !s.sharedBrowserOn {
		out.SharedBrowser = readinessComponent{State: "disabled", Evidence: "startup_configuration"}
	} else if s.browser == nil {
		out.SharedBrowser = readinessComponent{State: "unavailable", Evidence: "managed_browser_instance"}
	} else {
		running := s.browser.Running()
		state := "stopped"
		if running {
			state = "running"
		}
		out.SharedBrowser = readinessComponent{State: state, Evidence: "managed_browser_process", Configured: true, Enabled: true, Running: running}
	}

	switch s.isolation.Mode {
	case IsolationIsolated:
		out.Isolation = readinessComponent{State: "isolated", Evidence: "startup_self_test"}
	case IsolationDegraded:
		out.Isolation = readinessComponent{State: "degraded", Evidence: "startup_self_test"}
	default:
		state := "unverified"
		if runtime.GOOS == "windows" {
			state = "platform_check_required"
		}
		out.Isolation = readinessComponent{State: state, Evidence: "startup_self_test"}
	}

	writeJSON(w, http.StatusOK, out)
}
