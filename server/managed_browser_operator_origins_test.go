package server

import (
    "encoding/json"
    "testing"
)

func operatorOriginPlan(t *testing.T) managedBrowserPlan {
    t.Helper()
    var plan managedBrowserPlan
    if err := json.Unmarshal([]byte(`{
        "operator_approved_managed_browser": true,
        "allowed_origins": ["https://APP.example.test", "https://api.example.test:8443"],
        "roles": [{"sso": {"allowed_idp_origins": ["https://login.example.test"]}}]
    }`), &plan); err != nil {
        t.Fatal(err)
    }
    return plan
}

func TestManagedBrowserOperatorOriginIndependentApproval(t *testing.T) {
    plan := operatorOriginPlan(t)
    approved := "https://app.example.test,https://api.example.test:8443,https://login.example.test"
    if err := managedOperatorApprovesPlan(plan, approved); err != nil {
        t.Fatal("operator-approved application and IdP origins rejected:", err)
    }
    for name, value := range map[string]string{
        "unset": "", "missing_idp": "https://app.example.test,https://api.example.test:8443",
        "missing_api": "https://app.example.test,https://login.example.test",
        "wildcard": "https://*.example.test,https://api.example.test:8443,https://login.example.test",
        "duplicate": approved + ",https://app.example.test",
        "userinfo": "https://admin@app.example.test,https://api.example.test:8443,https://login.example.test",
        "path": "https://app.example.test/anything,https://api.example.test:8443,https://login.example.test",
    } {
        if err := managedOperatorApprovesPlan(plan, value); err == nil {
            t.Errorf("%s policy unexpectedly allowed", name)
        }
    }
    plan.AllowedOrigins = append(plan.AllowedOrigins, "https://new-target.example.test")
    if err := managedOperatorApprovesPlan(plan, approved); err == nil {
        t.Fatal("worker-created plan origin expanded operator's scope")
    }
}

func TestManagedBrowserOperatorOriginSyntax(t *testing.T) {
    for _, value := range []string{
        "https://app.example.test", "https://APP.example.test/",
        "https://api.example.test:8443", "http://127.0.0.1:8080",
        "https://[::1]:8443",
    } {
        if _, ok := exactManagedOrigin(value); !ok {
            t.Errorf("legitimate exact origin rejected: %q", value)
        }
    }
    for _, value := range []string{
        "", "file:///etc/passwd", "ws://app.example.test", "https://*.example.test",
        "https://app.example.test.evil.test/path", "https://app.example.test/path",
        "https://app.example.test?next=foo", "https://app.example.test#fragment",
        "https://user:pass@app.example.test", "https://app.example.test:000443",
        "https://app.example.test:0", "https://app.example.test:65536",
        "https://app.example.test.", "https://app.example.test\\@evil.test",
        "https://app.example.test%2fevil.test",
        "https://app.example.test //evil.test", "https://app.example.test//",
    } {
        if canonical, ok := exactManagedOrigin(value); ok {
            t.Errorf("ambiguous origin accepted: %q => %q", value, canonical)
        }
    }
}

func TestManagedBrowserOperatorRejectsUndeclaredSSOOrigin(t *testing.T) {
    plan := operatorOriginPlan(t)
    plan.Roles[0].SSO.AllowedIDPOrigins = append(
        plan.Roles[0].SSO.AllowedIDPOrigins, "https://other-idp.example.test")
    if managedOperatorApprovesPlan(plan,
        "https://app.example.test,https://api.example.test:8443,https://login.example.test") == nil {
        t.Fatal("worker-selected SSO IdP silently bypassed operator allowlist")
    }
}
