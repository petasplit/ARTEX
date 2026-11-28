package server

// Operator-controlled, exact-origin authorization for managed browser plans.
// The task workspace is worker-writable. A flag inside browser-plan.json is
// therefore insufficient to authorize new network destinations: every origin,
// including a popup SSO IdP, must also appear in a task-specific server
// environment variable that the worker cannot modify.
import (
    "errors"
    "net/url"
    "strconv"
    "strings"
)

const managedBrowserOriginsPrefix = "ARTEX_MANAGED_BROWSER_ORIGINS_T"

var errManagedOriginPolicy = errors.New("managed browser origins are not separately approved by the operator")

func exactManagedOrigin(raw string) (string, bool) {
    if raw == "" || len(raw) > 300 || strings.ContainsAny(raw, "*\\% \t\r\n") {
        return "", false
    }
    u, err := url.Parse(raw)
    if err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
        u.Opaque != "" || u.User != nil || u.Hostname() == "" ||
        u.Path != "" && u.Path != "/" || u.RawPath != "" ||
        u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
        strings.HasSuffix(u.Hostname(), ".") {
        return "", false
    }
    if port := u.Port(); port != "" {
        n, err := strconv.Atoi(port)
        if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
            return "", false
        }
    }
    // Reconstruct rather than trusting URL parser's permissive URL.String()
    // behavior. Default ports remain significant, matching the Python runner.
    result := strings.ToLower(u.Scheme + "://" + u.Host)
    if strings.ToLower(strings.TrimSuffix(raw, "/")) != result {
        return "", false
    }
    return result, true
}

// managedOperatorApprovesPlan is a preflight barrier. The operator explicitly
// configures ARTEX_MANAGED_BROWSER_ORIGINS_T<task-id> as a comma-separated
// list of exact origins. No agent-supplied plan field can add destinations.
// Existing target approval gates remain independently enforced: this policy
// does not replace their DNS/IP pin checks.
func managedOperatorApprovesPlan(plan managedBrowserPlan, operatorValue string) error {
    if len(operatorValue) == 0 || len(operatorValue) > 4096 ||
        len(plan.AllowedOrigins) == 0 || len(plan.AllowedOrigins) > 16 {
        return errManagedOriginPolicy
    }
    entries := strings.Split(operatorValue, ",")
    if len(entries) == 0 || len(entries) > 32 {
        return errManagedOriginPolicy
    }
    approved := make(map[string]bool, len(entries))
    for _, raw := range entries {
        canonical, ok := exactManagedOrigin(strings.TrimSpace(raw))
        if !ok || approved[canonical] {
            return errManagedOriginPolicy
        }
        approved[canonical] = true
    }
    check := func(raw string) bool {
        canonical, ok := exactManagedOrigin(raw)
        return ok && approved[canonical]
    }
    for _, origin := range plan.AllowedOrigins {
        if !check(origin) {
            return errManagedOriginPolicy
        }
    }
    for _, role := range plan.Roles {
        if role.SSO == nil {
            continue
        }
        if len(role.SSO.AllowedIDPOrigins) == 0 || len(role.SSO.AllowedIDPOrigins) > 4 {
            return errManagedOriginPolicy
        }
        for _, idp := range role.SSO.AllowedIDPOrigins {
            if !check(idp) {
                return errManagedOriginPolicy
            }
        }
    }
    return nil
}
