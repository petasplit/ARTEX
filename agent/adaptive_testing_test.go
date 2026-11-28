package agent

import (
	"strings"
	"testing"
)

func TestAdaptiveTestingGuide(t *testing.T) {
	got := adaptiveTestingGuide()
	for _, required := range []string{
		"adaptive-payload-engine", "negative control", "scope",
		"authenticated", "evidence", "reproducible",
	} {
		if !strings.Contains(strings.ToLower(got), strings.ToLower(required)) {
			t.Errorf("adaptive testing guide must contain %q", required)
		}
	}
}
