package agent

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

const assessmentSignalVersion = 2

// cloneAssessmentState gives mutations a rollback point. A rejected command or
// failed checkpoint write must not leave different in-memory and on-disk plans.
func cloneAssessmentState(state assessmentState) assessmentState {
	copy := state
	if state.Mission != nil {
		mission := *state.Mission
		mission.Roles = slices.Clone(state.Mission.Roles)
		mission.Requirements = slices.Clone(state.Mission.Requirements)
		copy.Mission = &mission
	}
	copy.Coverage = maps.Clone(state.Coverage)
	copy.Hypotheses = maps.Clone(state.Hypotheses)
	copy.Specialists = maps.Clone(state.Specialists)
	copy.Findings = maps.Clone(state.Findings)
	copy.Observed = maps.Clone(state.Observed)
	copy.ObservedOrder = slices.Clone(state.ObservedOrder)
	copy.HistoryOrder = slices.Clone(state.HistoryOrder)
	copy.SeenToolIDs = maps.Clone(state.SeenToolIDs)
	copy.BrowserIssues = slices.Clone(state.BrowserIssues)
	copy.ObservedDigest = maps.Clone(state.ObservedDigest)
	copy.InputDigest = maps.Clone(state.InputDigest)
	copy.HypothesisSignal = maps.Clone(state.HypothesisSignal)
	for key, values := range state.HypothesisSignal {
		copy.HypothesisSignal[key] = maps.Clone(values)
	}
	copy.PendingSignals = maps.Clone(state.PendingSignals)
	for key, values := range state.PendingSignals {
		copy.PendingSignals[key] = maps.Clone(values)
	}
	return copy
}

func (c *assessmentController) signalMatches(key, ref string, want bool) bool {
	if !strings.HasPrefix(ref, "tool:") {
		return false
	}
	id := strings.TrimPrefix(ref, "tool:")
	matched, recorded := c.data.HypothesisSignal[key][id]
	return recorded && matched == want && c.data.Observed[id] != "" && c.data.ObservedDigest[id] != "" && c.data.InputDigest[id] != ""
}

func (c *assessmentController) findingError(key string, f assessmentFinding) error {
	h := c.data.Hypotheses[key]
	if key == "" || f.Hypothesis != key || h.Status != "verified" || h.Marker == "" {
		return fmt.Errorf("verify the linked marker hypothesis first")
	}
	if f.Evidence != h.Evidence || f.Evidence == f.Control || f.Control == f.Recheck || f.Evidence == f.Recheck {
		return fmt.Errorf("finding needs the hypothesis evidence and three distinct tool-result references")
	}
	if !c.signalMatches(key, f.Evidence, true) || !c.signalMatches(key, f.Control, false) || !c.signalMatches(key, f.Recheck, true) {
		return fmt.Errorf("finding requires recorded, complete marker checks: present in evidence and recheck, absent in control")
	}
	control := c.data.InputDigest[strings.TrimPrefix(f.Control, "tool:")]
	if control == c.data.InputDigest[strings.TrimPrefix(f.Evidence, "tool:")] || control == c.data.InputDigest[strings.TrimPrefix(f.Recheck, "tool:")] {
		return fmt.Errorf("negative-control input must differ from both evidence and recheck inputs")
	}
	return nil
}

func assessmentBlockingGap(gap string) bool {
	return strings.HasPrefix(gap, "unfinished") || strings.HasPrefix(gap, "unresolved") || strings.HasPrefix(gap, "unreported") || gap == "scope not recorded" || gap == "no surface coverage recorded"
}

// evidenceCache avoids repeatedly hashing the same imported report in one read.
// The cache is never shared across calls, so file changes remain observable.
func (c *assessmentController) evidenceCache() func(string) bool {
	cache := map[string]bool{}
	return func(ref string) bool {
		if value, ok := cache[ref]; ok {
			return value
		}
		value := c.evidence(ref)
		cache[ref] = value
		return value
	}
}
