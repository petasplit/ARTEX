package agent

import (
	"strings"
	"testing"
)

func TestAuthenticatedBrowserGuide(t *testing.T) {
	g := authenticatedBrowserGuide()
	for _, term := range []string{"browser-plan.json", "authenticated-browser-engine", "--validate-only", "assessment-input.json", "MFA", "scope"} {
		if !strings.Contains(g, term) {
			t.Fatalf("browser guidance missing %q", term)
		}
	}
}
