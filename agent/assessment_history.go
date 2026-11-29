package agent

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"
)

const (
	assessmentHistoryLimit = 1000
	assessmentSeenLimit    = 20000
)

func assessmentToolIDHash(id string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(id))) }

// Seen IDs prevent evicted calls from being readmitted and rescored under a
// later hypothesis. They store only ID hashes, never arguments or responses.
func (c *assessmentController) normalizeHistory() {
	if c.data.SeenToolIDs == nil {
		c.data.SeenToolIDs = map[string]bool{}
	}
	present := map[string]bool{}
	order := []string{}
	for _, id := range append(append([]string{}, c.data.HistoryOrder...), c.data.ObservedOrder...) {
		if present[id] {
			continue
		}
		if _, ok := c.data.InputDigest[id]; !ok {
			if _, ok = c.data.Observed[id]; !ok {
				continue
			}
		}
		present[id] = true
		order = append(order, id)
	}
	var rest []string
	for id := range c.data.InputDigest {
		if !present[id] {
			rest = append(rest, id)
			present[id] = true
		}
	}
	for id := range c.data.Observed {
		if !present[id] {
			rest = append(rest, id)
			present[id] = true
		}
	}
	sort.Strings(rest)
	c.data.HistoryOrder = append(order, rest...)
	for _, id := range c.data.HistoryOrder {
		c.data.SeenToolIDs[assessmentToolIDHash(id)] = true
	}
}

func (c *assessmentController) pinnedHistory() map[string]bool {
	pins := map[string]bool{}
	add := func(ref string) {
		if strings.HasPrefix(ref, "tool:") {
			pins[strings.TrimPrefix(ref, "tool:")] = true
		}
	}
	for _, item := range c.data.Coverage {
		add(item.Evidence)
	}
	for _, item := range c.data.Hypotheses {
		add(item.Evidence)
	}
	for _, item := range c.data.Specialists {
		add(item.Evidence)
	}
	for _, f := range c.data.Findings {
		add(f.Evidence)
		add(f.Control)
		add(f.Recheck)
	}
	for id := range c.data.PendingSignals {
		pins[id] = true
	}
	return pins
}

func (c *assessmentController) evictHistory(pins map[string]bool) bool {
	for i, id := range c.data.HistoryOrder {
		if pins[id] {
			continue
		}
		c.data.HistoryOrder = append(c.data.HistoryOrder[:i], c.data.HistoryOrder[i+1:]...)
		delete(c.data.Observed, id)
		delete(c.data.ObservedDigest, id)
		delete(c.data.InputDigest, id)
		for key, signals := range c.data.HypothesisSignal {
			delete(signals, id)
			if len(signals) == 0 {
				delete(c.data.HypothesisSignal, key)
			}
		}
		order := c.data.ObservedOrder[:0]
		for _, other := range c.data.ObservedOrder {
			if other != id {
				order = append(order, other)
			}
		}
		c.data.ObservedOrder = order
		c.data.HistoryEvictions++
		return true
	}
	return false
}

func (c *assessmentController) admitHistory(id string) bool {
	if c.data.SeenToolIDs == nil {
		c.normalizeHistory()
	}
	hash := assessmentToolIDHash(id)
	if c.data.SeenToolIDs[hash] {
		return false
	}
	if len(c.data.SeenToolIDs) >= assessmentSeenLimit {
		c.data.HistoryDropped++
		c.data.Outcome = "running"
		return false
	}
	c.data.SeenToolIDs[hash] = true
	pins := c.pinnedHistory()
	for len(c.data.HistoryOrder) >= assessmentHistoryLimit {
		if !c.evictHistory(pins) {
			c.data.HistoryDropped++
			c.data.Outcome = "running"
			return false
		}
	}
	c.data.HistoryOrder = append(c.data.HistoryOrder, id)
	return true
}

func (c *assessmentController) historySummary() map[string]any {
	return map[string]any{"retained": len(c.data.HistoryOrder), "retained_limit": assessmentHistoryLimit, "seen_ids": len(c.data.SeenToolIDs), "seen_id_limit": assessmentSeenLimit, "evicted_unreferenced": c.data.HistoryEvictions, "dropped_events": c.data.HistoryDropped, "pinned": len(c.pinnedHistory())}
}
