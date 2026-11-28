package server

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestManagedBrowserApprovedPlanDigestBindsAllFields(t *testing.T) {
	// The operator must approve the exact bytes, including selectors, signup
	// flags, test roles, request caps and all other browser-plan settings.
	original := []byte(`{"allowed_origins":["https://lab.example.test"],"roles":[{"id":"member","signup":{"enabled":false}}],"operator_approved_managed_browser":true}`)
	sum := sha256.Sum256(original)
	approved := hex.EncodeToString(sum[:])
	if got, err := approvedManagedPlanDigest(original, approved); err != nil || got != approved {
		t.Fatal("approved plan rejected", err)
	}
	for name, altered := range map[string][]byte{
		"signup_switched_on":    []byte(strings.ReplaceAll(string(original), `"enabled":false`, `"enabled":true`)),
		"selector_or_identity":  []byte(strings.ReplaceAll(string(original), "member", "admin")),
		"added_origin":          []byte(strings.ReplaceAll(string(original), "lab.example.test", "other.example.test")),
		"whitespace_difference": append(append([]byte(nil), original...), '\n'),
	} {
		if _, err := approvedManagedPlanDigest(altered, approved); err == nil {
			t.Errorf("%s mutated operator-approved plan undetected", name)
		}
	}
}

func TestManagedBrowserApprovedPlanDigestRejectsMissingMalformedAndTooLarge(t *testing.T) {
	plan := []byte(`{"operator_approved_managed_browser":true}`)
	sum := sha256.Sum256(plan)
	safe := hex.EncodeToString(sum[:])
	for _, invalid := range []string{"", "no", strings.ToUpper(safe), strings.Repeat("z", 64), safe + "a", " " + safe} {
		if _, err := approvedManagedPlanDigest(plan, invalid); err == nil {
			t.Errorf("invalid digest was accepted: %q", invalid)
		}
	}
	if _, err := approvedManagedPlanDigest([]byte("{}"), safe); err == nil {
		t.Fatal("plan bytes changed but digest still accepted")
	}
	if _, err := approvedManagedPlanDigest(make([]byte, 1<<20+1), safe); err == nil {
		t.Fatal("oversized plan unexpectedly accepted")
	}
}
