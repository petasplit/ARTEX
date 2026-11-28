package server

// Server-owned exact-origin authorization for the managed Playwright runner.
// Plan-defined origins never authorize themselves. This allowlist is a second
// operator consent channel and DOES NOT replace ARTEX's native DNS/IP pin gate.
import (
	"errors"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const managedOriginsPrefix = "ARTEX_MANAGED_BROWSER_ORIGINS_T"

// managedBrowserOrigin allows an exact http(s) origin, without userinfo,
// wildcard, path, query, fragment, or a non-numeric/out-of-range port.
// Its returned spelling matches the Python runner's scheme/host/port checks.
func managedBrowserOrigin(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 253 || strings.ContainsAny(raw, "*\\ \t\n\r") {
		return "", errors.New("invalid managed browser origin")
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil ||
		(u.Scheme != "http" && u.Scheme != "https") ||
		u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") ||
		u.RawPath != "" || u.Opaque != "" {
		return "", errors.New("invalid managed browser origin")
	}
	host := strings.ToLower(u.Hostname())
	if host != u.Hostname() && strings.HasSuffix(host, ".") {
		return "", errors.New("invalid managed browser host")
	}
	if strings.HasSuffix(host, ".") || strings.Contains(host, "%") ||
		strings.Contains(host, "..") || strings.Contains(host, "@") {
		return "", errors.New("invalid managed browser host")
	}
	port := ""
	if u.Port() != "" {
		num, err := strconv.Atoi(u.Port())
		if err != nil || num <= 0 || num > 65535 {
			return "", errors.New("invalid managed browser port")
		}
		port = strconv.Itoa(num)
	}
	if strings.Contains(host, ":") {
		if net.ParseIP(host) == nil {
			return "", errors.New("invalid managed browser IPv6 origin")
		}
		host = "[" + host + "]"
	} else {
		for _, label := range strings.Split(host, ".") {
			if label == "" {
				return "", errors.New("invalid managed browser hostname")
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z') &&
					!(c >= '0' && c <= '9') && c != '-' {
					return "", errors.New("invalid managed browser hostname")
				}
			}
		}
	}
	canon := u.Scheme + "://" + host
	if port != "" {
		canon += ":" + port
	}
	// Refuse ambiguous alternate spellings (including case folding), rather
	// than relying on the Go/Python URL parsers to normalize identically.
	if strings.TrimSuffix(raw, "/") != canon {
		return "", errors.New("managed browser origin is not canonical")
	}
	return canon, nil
}

func managedBrowserOriginsEnv(taskID int64) string {
	return managedOriginsPrefix + strconv.FormatInt(taskID, 10)
}

// A nonempty per-task server env variable is required. App and SSO IdP
// origins must be a subset, with no wildcard or suffix matching. Any invalid
// entry, including an operator typo, fails closed instead of being ignored.
func managedBrowserOperatorOrigins(plan managedBrowserPlan, taskID int64) error {
	if taskID <= 0 {
		return errors.New("missing managed browser task ID")
	}
	raw := os.Getenv(managedBrowserOriginsEnv(taskID))
	if raw == "" || len(raw) > 2048 {
		return errors.New("task operator origin allowlist missing")
	}
	allow := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		canonical, err := managedBrowserOrigin(part)
		if err != nil || allow[canonical] {
			return errors.New("task operator origin allowlist invalid")
		}
		allow[canonical] = true
	}
	if len(allow) == 0 || len(allow) > 24 ||
		len(plan.AllowedOrigins) == 0 || len(plan.AllowedOrigins) > 16 {
		return errors.New("task operator origin count invalid")
	}
	for _, origin := range plan.AllowedOrigins {
		canonical, err := managedBrowserOrigin(origin)
		if err != nil || !allow[canonical] {
			return errors.New("browser plan origin not operator-authorized")
		}
	}
	for _, role := range plan.Roles {
		if role.SSO == nil {
			continue
		}
		if len(role.SSO.AllowedIDPOrigins) == 0 || len(role.SSO.AllowedIDPOrigins) > 4 {
			return errors.New("SSO IdP origins are missing or excessive")
		}
		for _, idp := range role.SSO.AllowedIDPOrigins {
			canonical, err := managedBrowserOrigin(idp)
			if err != nil || !allow[canonical] {
				return errors.New("SSO IdP origin not operator-authorized")
			}
		}
	}
	return nil
}
