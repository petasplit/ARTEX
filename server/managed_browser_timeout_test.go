package server

import (
	"testing"
	"time"
)

func TestManagedBrowserTimeoutDefaultAndBounds(t *testing.T) {
	for _, c := range []struct {
		value string
		want  time.Duration
		ok    bool
	}{
		{"", 600 * time.Second, true},
		{"120", 120 * time.Second, true},
		{"600", 600 * time.Second, true},
		{"1800", 1800 * time.Second, true},
		{"119", 0, false},
		{"1801", 0, false},
		{"0", 0, false},
		{"-1", 0, false},
		{"nan", 0, false},
		{"1.5", 0, false},
	} {
		got, err := managedBrowserTimeout(c.value)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("timeout %q: got=%v err=%v, want=%v ok=%v", c.value, got, err, c.want, c.ok)
		}
	}
}
