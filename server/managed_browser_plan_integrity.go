package server

// A separate operator-owned digest approves the *contents* of a managed
// browser plan, not just its origins. The intent file is worker-writable:
// an approval boolean embedded in that file is not an authorization boundary.
// The Python child rechecks the same digest after reading the file, closing
// the ordinary check-then-open gap between server preflight and subprocess.
import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

const managedBrowserPlanDigestPrefix = "ARTEX_MANAGED_BROWSER_PLAN_SHA256_T"
const managedBrowserChildPlanDigestEnv = "ARTEX_BROWSER_APPROVED_PLAN_SHA256"

var errManagedPlanNotApproved = errors.New("managed browser plan bytes require separate operator approval")

func approvedManagedPlanDigest(plan []byte, expected string) (string, error) {
	if len(plan) < 2 || len(plan) > 1<<20 || len(expected) != sha256.Size*2 {
		return "", errManagedPlanNotApproved
	}
	approved, err := hex.DecodeString(expected)
	if err != nil || hex.EncodeToString(approved) != expected {
		return "", errManagedPlanNotApproved
	}
	actual := sha256.Sum256(plan)
	if !hmac.Equal(approved, actual[:]) {
		return "", errManagedPlanNotApproved
	}
	return expected, nil
}
