package indicators

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/core/domain"
)

const (
	// DefaultIdentity is the workflow that signs the project's feed, at the
	// branch it runs from, and DefaultIssuer who vouches for it: GitHub's OIDC
	// provider. Another workflow, branch, repository or fork has another
	// identity.
	DefaultIdentity = "https://github.com/Ayege/Cigua/.github/workflows/skill-feed.yml@refs/heads/main"
	DefaultIssuer   = "https://token.actions.githubusercontent.com"

	// MinCosign is the oldest cosign that is trusted to verify: 3.1.6 fixes
	// GHSA-m887-h3mp-ww97 and three related advisories.
	MinCosign = "3.1.6"

	// feedSubject names the feed in the statement that a key signs.
	feedSubject = "skill-indicators.json"

	algSHA256 = "sha256"
)

// Verifier checks the signature file of a feed and says who signed it.
type Verifier interface {
	// Suffix is what the signature file's name adds to the feed's.
	Suffix() string
	Verify(ctx context.Context, feed, signature []byte) (signer string, err error)
}

// Key verifies a DSSE envelope with public keys, for an organisation's own
// feed and for networks without Sigstore. The envelope and the keys are those
// of policy bundles (ADR-0045).
type Key struct{ Envelope attest.EnvelopeVerifier }

// Suffix implements Verifier.
func (Key) Suffix() string { return ".dsse" }

// Verify implements Verifier.
func (k Key) Verify(ctx context.Context, feed, signature []byte) (string, error) {
	st, signer, err := k.Envelope.VerifyEnvelope(ctx, signature)
	if err != nil {
		return "", err
	}
	// A model signature or a policy bundle of the same key is no feed.
	if st.PredicateType != domain.PredicateSkillIndicators {
		return "", fmt.Errorf("the envelope is %.100q, not an indicator feed", st.PredicateType)
	}
	h := sha256.Sum256(feed)
	if len(st.Subjects) != 1 || st.Subjects[0].Digest[algSHA256] != hex.EncodeToString(h[:]) {
		return "", errors.New("the envelope signs another file")
	}
	return signer, nil
}

// Statement is what a key signs over a feed.
func Statement(feed []byte) domain.Statement {
	h := sha256.Sum256(feed)
	return domain.Statement{Subjects: []domain.Subject{{Name: feedSubject, Digest: map[string]string{algSHA256: hex.EncodeToString(h[:])}}},
		PredicateType: domain.PredicateSkillIndicators}
}

// Keyless verifies a Sigstore bundle with the cosign program: the certificate
// must name exactly this identity and issuer, and the signature must be in the
// transparency log. cosign fetches Sigstore's trust root, so this needs a
// network; a scan does not run it.
type Keyless struct {
	Identity, Issuer string
	// Cosign is the program, "cosign" on PATH when empty.
	Cosign string
}

// Suffix implements Verifier.
func (Keyless) Suffix() string { return ".sigstore.json" }

// Verify implements Verifier.
func (k Keyless) Verify(ctx context.Context, feed, signature []byte) (string, error) {
	if k.Identity == "" || k.Issuer == "" {
		return "", errors.New("a keyless signature needs the identity and the issuer that are trusted")
	}
	name := k.Cosign
	if name == "" {
		name = "cosign"
	}
	bin, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("cosign %s or later is needed to verify a keyless signature, and it is not on PATH: %w", MinCosign, err)
	}
	if err := checkCosign(ctx, bin); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "cigua-feed-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	blob, bundle := filepath.Join(dir, feedSubject), filepath.Join(dir, "bundle.json")
	if err := errors.Join(os.WriteFile(blob, feed, 0o600), os.WriteFile(bundle, signature, 0o600)); err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, bin, "verify-blob", "--bundle="+bundle, "--certificate-identity="+k.Identity, "--certificate-oidc-issuer="+k.Issuer, blob) // #nosec G204 -- the cosign on PATH; the values are flags of their own
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("cosign verify-blob, for %s: %w: %s", k.Identity, err, domain.CleanJudgeText(out.String(), 300))
	}
	return "keyless " + k.Identity + " " + k.Issuer, nil
}

// checkCosign refuses a cosign with known flaws in what it verifies, and one
// that does not say its version.
func checkCosign(ctx context.Context, bin string) error {
	out, err := exec.CommandContext(ctx, bin, "version", "--json").Output() // #nosec G204 -- the cosign on PATH
	if err != nil {
		return fmt.Errorf("cosign version: %w", err)
	}
	var v struct {
		GitVersion string `json:"gitVersion"`
	}
	if err := json.Unmarshal(out, &v); err != nil || !strings.HasPrefix(v.GitVersion, "v") {
		return fmt.Errorf("cosign does not say its version; %s or later is needed", MinCosign)
	}
	if domain.CompareVersions(v.GitVersion, MinCosign) < 0 {
		return fmt.Errorf("cosign %.40s has known flaws in verification (GHSA-m887-h3mp-ww97); %s or later is needed", v.GitVersion, MinCosign)
	}
	return nil
}
