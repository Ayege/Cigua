package credtest

import (
	"crypto/fips140"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// FIPSOnly reports whether the calling test runs in strict FIPS 140 mode
// (GODEBUG=fips140=only), where crypto/hmac panics on a key under 112 bits.
// When it does not, FIPSOnly runs the test again in a child process in that
// mode, fails if the child fails, and returns false: the caller returns.
// Call it first in a top-level test.
func FIPSOnly(t *testing.T) bool {
	t.Helper()
	if fips140.Enforced() {
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.count=1", "-test.v") // #nosec G204 G702 -- the test binary itself, run again
	cmd.Env = append(os.Environ(), "GODEBUG="+strings.Trim(os.Getenv("GODEBUG")+",fips140=only", ","))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("under GODEBUG=fips140=only: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("under GODEBUG=fips140=only, %s did not run:\n%s", t.Name(), out)
	}
	return false
}
