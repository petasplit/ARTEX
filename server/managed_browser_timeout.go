package server

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

const managedBrowserTimeoutEnv = "ARTEX_MANAGED_BROWSER_TIMEOUT_SECONDS"
const managedBrowserDefaultTimeout = 600 * time.Second

// Managed browser runs often need to authenticate more than one test role.
// Two minutes is insufficient for a bounded multi-role flow, especially on
// slower IdPs. The operator can choose 120-1800 seconds; malformed settings
// fail closed rather than silently disabling the deadline.
func managedBrowserTimeout(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return managedBrowserDefaultTimeout, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 120 || n > 1800 {
		return 0, errors.New("managed browser timeout must be 120-1800 seconds")
	}
	return time.Duration(n) * time.Second, nil
}
