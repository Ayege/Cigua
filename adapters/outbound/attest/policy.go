package attest

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// Signed policy bundles (ADR-0045): a policy directory carries bundle.dsse,
// a DSSE envelope over an in-toto statement that lists the SHA-256 of every
// other file in the directory. A missing, extra or changed file, or an
// envelope no trusted key or identity signed, stops the load.

// PolicyEnvelopeFile is the envelope `cigua policy sign` writes into a
// policy directory.
const PolicyEnvelopeFile = "bundle.dsse"

// MaxPolicyBytes bounds what ReadPolicyDir reads. A policy directory is
// small; a ConfigMap holds at most 1 MiB.
const MaxPolicyBytes = 32 << 20

// Why a policy directory did not verify. Errors wrap one of these.
var (
	// ErrPolicyUnsigned: the directory has no bundle.dsse.
	ErrPolicyUnsigned = errors.New("not signed")
	// ErrPolicySignature: no trusted key or identity signed the envelope,
	// or it is not a policy-bundle statement.
	ErrPolicySignature = errors.New("signature not verified")
	// ErrPolicyContents: the files differ from the signed manifest.
	ErrPolicyContents = errors.New("contents do not match the signed manifest")
)

// PolicyDir is a policy directory read into memory.
type PolicyDir struct {
	Name     string            // base name of the directory (the statement subject)
	Files    map[string][]byte // slash-separated relative path -> contents; every file but the envelope
	Envelope []byte            // bundle.dsse; nil when the directory has none
}

// PolicyManifest is what a verified policy bundle says.
type PolicyManifest struct {
	Digest   string            // sha256:<hex> over the ordered file list (the subject digest)
	Files    map[string]string // name -> sha256 hex
	SignedAt time.Time
	Signer   string // "key <id>", or the keyless identity
}

// EnvelopeVerifier checks the signature of an envelope file and returns the
// statement it carries and who signed it.
type EnvelopeVerifier interface {
	VerifyEnvelope(ctx context.Context, envelope []byte) (domain.Statement, string, error)
}

// KeyVerifier verifies DSSE envelopes against trusted ECDSA P-256 keys (the
// keys `cigua keygen` writes).
type KeyVerifier struct {
	Keys []*ecdsa.PublicKey
}

// VerifyEnvelope implements EnvelopeVerifier.
func (k KeyVerifier) VerifyEnvelope(_ context.Context, b []byte) (domain.Statement, string, error) {
	e, err := UnmarshalEnvelope(b)
	if err != nil {
		return domain.Statement{}, "", fmt.Errorf("envelope: %w", err)
	}
	st, key, err := verifyKeys(e, k.Keys)
	if err != nil {
		return domain.Statement{}, "", err
	}
	return st, "key " + KeyID(key), nil
}

// ReadPolicyDir reads every file under dir through os.Root, so a read never
// leaves dir. A symlink is followed when it stays inside dir and names a
// regular file; any other symlink or special file is an error. Entries whose
// name starts with ".." are skipped: the kubelet keeps a ConfigMap volume's
// files in ..<timestamp>/ behind a ..data link, and the visible names link
// there. The top-level bundle.dsse is returned apart from the files.
func ReadPolicyDir(dir string) (PolicyDir, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return PolicyDir{}, err
	}
	defer func() { _ = root.Close() }() // read-only: nothing to flush
	pd := PolicyDir{Name: filepath.Base(filepath.Clean(dir)), Files: map[string][]byte{}}
	total := 0
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p != "." && strings.HasPrefix(d.Name(), "..") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, err := root.Stat(p) // follows a symlink, inside the root only
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%q is not a regular file (a symlink to a directory, or a special file)", p)
		}
		if total += int(info.Size()); total > MaxPolicyBytes {
			return fmt.Errorf("more than %d bytes of files", MaxPolicyBytes)
		}
		b, err := root.ReadFile(p)
		if err != nil {
			return err
		}
		if p == PolicyEnvelopeFile {
			pd.Envelope = b
		} else {
			pd.Files[p] = b
		}
		return nil
	})
	if err != nil {
		return PolicyDir{}, err
	}
	return pd, nil
}

// PolicyStatement builds the statement `cigua policy sign` signs: every
// file's SHA-256, the subject digest over the ordered list (as for model
// signatures), and when it was signed. A later bundle carries a later
// signed_at; a reload refuses an older one.
func PolicyStatement(pd PolicyDir, signedAt time.Time) domain.Statement {
	digests := map[string]string{}
	for name, b := range pd.Files {
		h := sha256.Sum256(b)
		digests[name] = hex.EncodeToString(h[:])
	}
	files := make([]any, 0, len(digests))
	for _, name := range sortedKeys(digests) {
		files = append(files, map[string]any{"name": name, "digest": map[string]any{algSHA256: digests[name]}})
	}
	return domain.Statement{
		Subjects:      []domain.Subject{{Name: pd.Name, Digest: map[string]string{algSHA256: manifestDigest(digests)}}},
		PredicateType: domain.PredicatePolicyBundle,
		Predicate:     map[string]any{"files": files, "signed_at": signedAt.UTC().Format(time.RFC3339)},
	}
}

// VerifyPolicyDir checks pd: its envelope verifies with v, it carries a
// policy-bundle statement, and that statement lists exactly the files of pd
// with the same digests. The error names the missing, extra and changed
// files, quoted and at most maxNamed of each kind.
func VerifyPolicyDir(ctx context.Context, pd PolicyDir, v EnvelopeVerifier) (PolicyManifest, error) {
	if pd.Envelope == nil {
		return PolicyManifest{}, fmt.Errorf("%w: no %s", ErrPolicyUnsigned, PolicyEnvelopeFile)
	}
	if v == nil {
		return PolicyManifest{}, fmt.Errorf("%w: no trusted keys or identity configured", ErrPolicySignature)
	}
	st, signer, err := v.VerifyEnvelope(ctx, pd.Envelope)
	if err != nil {
		return PolicyManifest{}, fmt.Errorf("%w: %v", ErrPolicySignature, err)
	}
	m, err := policyManifest(st)
	if err != nil {
		return PolicyManifest{}, fmt.Errorf("%w: %v", ErrPolicySignature, err)
	}
	m.Signer = signer
	got := map[string]string{}
	for name, b := range pd.Files {
		h := sha256.Sum256(b)
		got[name] = hex.EncodeToString(h[:])
	}
	changed, extra, missing := diffDigests(m.Files, got)
	if len(missing)+len(extra)+len(changed) > 0 {
		var parts []string
		for _, p := range []struct {
			label string
			names []string
		}{{"missing", missing}, {"not in the manifest", extra}, {"changed", changed}} {
			if len(p.names) > 0 {
				parts = append(parts, p.label+": "+namedFiles(p.names))
			}
		}
		return PolicyManifest{}, fmt.Errorf("%w: %s", ErrPolicyContents, strings.Join(parts, "; "))
	}
	if want := "sha256:" + manifestDigest(got); m.Digest != want {
		return PolicyManifest{}, fmt.Errorf("%w: subject digest %s, files give %s", ErrPolicyContents, m.Digest, want)
	}
	return m, nil
}

// policyManifest reads a policy-bundle statement strictly: a known
// predicate type, one subject, a list of unique clean relative names with
// SHA-256 digests, and signed_at.
func policyManifest(st domain.Statement) (PolicyManifest, error) {
	if st.PredicateType != domain.PredicatePolicyBundle {
		return PolicyManifest{}, fmt.Errorf("the envelope is %s, not a policy bundle", st.PredicateType)
	}
	if len(st.Subjects) != 1 || st.Subjects[0].Digest[algSHA256] == "" {
		return PolicyManifest{}, errors.New("a policy bundle has one subject with a sha256 digest")
	}
	at, _ := st.Predicate["signed_at"].(string)
	signedAt, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return PolicyManifest{}, fmt.Errorf("signed_at %q: want an RFC 3339 time", at)
	}
	list, ok := st.Predicate["files"].([]any)
	if !ok {
		return PolicyManifest{}, errors.New("the manifest has no files list")
	}
	m := PolicyManifest{Digest: "sha256:" + st.Subjects[0].Digest[algSHA256], Files: map[string]string{}, SignedAt: signedAt}
	for _, x := range list {
		f, _ := x.(map[string]any)
		name, _ := f["name"].(string)
		dg, _ := f["digest"].(map[string]any)
		d, _ := dg[algSHA256].(string)
		if name == "" || d == "" {
			return PolicyManifest{}, errors.New("a manifest entry has no name or sha256 digest")
		}
		if name != path.Clean(name) || path.IsAbs(name) || name == "." || strings.HasPrefix(name, "../") || name == ".." || name == PolicyEnvelopeFile {
			return PolicyManifest{}, fmt.Errorf("manifest entry %q is not a relative file name inside the directory", name)
		}
		if _, dup := m.Files[name]; dup {
			return PolicyManifest{}, fmt.Errorf("manifest lists %q twice", name)
		}
		m.Files[name] = d
	}
	return m, nil
}

// PolicyEnvelopeSignedAt returns when a policy-bundle envelope was signed,
// once its signature verifies with v (the files are not checked): the
// operator compares a new bundle with the one it rendered before.
func PolicyEnvelopeSignedAt(ctx context.Context, v EnvelopeVerifier, envelope []byte) (time.Time, error) {
	if v == nil {
		return time.Time{}, fmt.Errorf("%w: no trusted keys or identity configured", ErrPolicySignature)
	}
	st, _, err := v.VerifyEnvelope(ctx, envelope)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %v", ErrPolicySignature, err)
	}
	m, err := policyManifest(st)
	if err != nil {
		return time.Time{}, err
	}
	return m.SignedAt, nil
}

// manifestDigest is the hex SHA-256 over "name\0digest\n" lines in name
// order (the model-signing manifest layout).
func manifestDigest(digests map[string]string) string {
	h := sha256.New()
	for _, name := range sortedKeys(digests) {
		fmt.Fprintf(h, "%s\x00%s\n", name, digests[name])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// diffDigests compares the files on disk with the signed ones, each a map of
// name to digest: the names whose digest differs, those only on disk and
// those only signed, each sorted. Policy bundles and models both use it.
func diffDigests(signed, disk map[string]string) (changed, added, removed []string) {
	for name, d := range disk {
		switch s, ok := signed[name]; {
		case !ok:
			added = append(added, name)
		case s != d:
			changed = append(changed, name)
		}
	}
	for name := range signed {
		if _, ok := disk[name]; !ok {
			removed = append(removed, name)
		}
	}
	sort.Strings(changed)
	sort.Strings(added)
	sort.Strings(removed)
	return changed, added, removed
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
