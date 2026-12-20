package app

import (
	"cmp"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// How a finding stands against what the gate was told to let through before
// the scan (Known.Take). The CI gate rule turns it into a reason.
const (
	KnownBaseline = "baseline"
	KnownExisting = "existing"

	// Why a finding with a known fingerprint is still new.
	NoteFileChanged = "file_changed"
	NoteOverCount   = "over_count"
)

// DateLayout is how the gate writes and reads dates: YYYY-MM-DD, in UTC.
const DateLayout = time.DateOnly

// MaxExceptionDays is how far ahead of the scan an exception may expire.
const MaxExceptionDays = 366

// Known is the findings a scan lets through because they were accepted
// before it: the entries of a baseline file, or the findings of the tree at
// a git revision. Take is called once per finding, in report order, and uses
// up one accepted occurrence, so a fingerprint that occurs more often than
// it was accepted has its extra findings new.
type Known interface {
	// Take says how the finding with this fingerprint stands: known is
	// KnownBaseline, KnownExisting or empty, and note, when known is empty,
	// says why a fingerprint that was accepted does not cover this finding
	// (NoteFileChanged, NoteOverCount). file is where the finding's file is on
	// this machine, whatever location the report names.
	Take(fingerprint, file string) (known, note string)
}

// BaselineEntry is one finding a baseline file accepts. It holds the
// fingerprint that matches and the rest for the people who read the file.
type BaselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	ID          string `json:"id"`
	Path        string `json:"path"`
	Source      string `json:"source"`
	Message     string `json:"message"`
	SHA256      string `json:"sha256"`
	Created     string `json:"created"`
}

// BaselineKnown accepts the findings of a baseline whose fingerprint and
// whose file's SHA-256 are the same as an entry's. A file that changed since
// the baseline was written is not accepted: a baseline accepts these exact
// files, so a model file swapped for another payload with the same message
// is not hidden.
type BaselineKnown struct {
	digest func(file string) string
	left   map[digestKey]int
	// held is how many entries each fingerprint has, whatever their digest.
	held map[string]int
	// kept is how many entries each key had, to tell a used-up count from a
	// changed file.
	kept map[digestKey]int
}

type digestKey struct{ fingerprint, sha string }

// NewBaselineKnown builds the matcher for entries. digest returns the
// lowercase hex SHA-256 of a file's bytes, or "" when it cannot be read: such
// a finding is never accepted.
func NewBaselineKnown(entries []BaselineEntry, digest func(file string) string) *BaselineKnown {
	b := &BaselineKnown{digest: digest, left: map[digestKey]int{}, held: map[string]int{}, kept: map[digestKey]int{}}
	for _, e := range entries {
		k := digestKey{e.Fingerprint, e.SHA256}
		b.left[k]++
		b.kept[k]++
		b.held[e.Fingerprint]++
	}
	return b
}

// Take implements Known.
func (b *BaselineKnown) Take(fingerprint, file string) (string, string) {
	if b.held[fingerprint] == 0 {
		return "", ""
	}
	k := digestKey{fingerprint, b.digest(file)}
	switch {
	case k.sha == "" || b.kept[k] == 0:
		return "", NoteFileChanged
	case b.left[k] == 0:
		return "", NoteOverCount
	}
	b.left[k]--
	return KnownBaseline, ""
}

// ExistingKnown accepts the findings that the tree at a revision already
// had, counted per fingerprint. Unlike a baseline it does not look at the
// file's bytes, so that a change that edits a file is not failed by that
// file's old findings.
type ExistingKnown struct {
	left map[string]int
}

// NewExistingKnown builds the matcher from the fingerprints of the findings
// at the revision, one per finding.
func NewExistingKnown(fingerprints []string) *ExistingKnown {
	e := &ExistingKnown{left: map[string]int{}}
	for _, fp := range fingerprints {
		e.left[fp]++
	}
	return e
}

// Take implements Known.
func (e *ExistingKnown) Take(fingerprint, _ string) (string, string) {
	if e.left[fingerprint] == 0 {
		return "", ""
	}
	e.left[fingerprint]--
	return KnownExisting, ""
}

// Exception lets one finding through, for a person's reason, until a date.
// It is written by hand: the file that holds it is refused unless every
// entry is complete (ValidateExceptions).
type Exception struct {
	// ID is a detection id of the catalog, and Path the file's path under the
	// top of its git repository (relative to the scanned root outside one),
	// written exactly as the scan names it (domain.RepoPath).
	ID   string `json:"id"`
	Path string `json:"path"`
	// Fingerprint narrows the exception to one finding of that id in that
	// file; empty covers every finding of the id in the file.
	Fingerprint string `json:"fingerprint"`
	Reason      string `json:"reason"`
	Owner       string `json:"owner"`
	// Expires is the last day the exception applies, YYYY-MM-DD.
	Expires string `json:"expires"`
}

var driveLetter = regexp.MustCompile(`^[A-Za-z]:`)

var fingerprintForm = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ValidateExceptions refuses a list in which any entry misses a required
// field, names an id that the catalog does not have, writes a path that is
// absolute, climbs out of the root, has a wildcard or is not in its clean
// form, or expires more than MaxExceptionDays after today. An exception
// whose date is past is not refused: it does not apply, and the gate says so.
func ValidateExceptions(es []Exception, cat *domain.Catalog, today time.Time) error {
	day := today.UTC().Truncate(24 * time.Hour)
	for i, e := range es {
		if err := validateException(e, cat, day); err != nil {
			return fmt.Errorf("entry %d (%s at %s): %w", i+1, e.ID, e.Path, err)
		}
	}
	return nil
}

func validateException(e Exception, cat *domain.Catalog, today time.Time) error {
	if strings.TrimSpace(e.ID) == "" {
		return fmt.Errorf("id is required")
	}
	if _, ok := cat.Lookup(domain.DetectionID(e.ID)); !ok {
		return fmt.Errorf("id %s is not a detection of the catalog", e.ID)
	}
	if err := validateExceptionPath(e.Path); err != nil {
		return err
	}
	if e.Fingerprint != "" && !fingerprintForm.MatchString(e.Fingerprint) {
		return fmt.Errorf("fingerprint must be the 32 lowercase hex digits that cigua baseline writes and SARIF carries under partialFingerprints cigua/fingerprint/v1")
	}
	for name, v := range map[string]string{"reason": e.Reason, "owner": e.Owner, "expires": e.Expires} {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("%s is required", name)
		}
	}
	d, err := time.Parse(DateLayout, e.Expires)
	if err != nil || d.Format(DateLayout) != e.Expires {
		return fmt.Errorf("expires %q is not a date written YYYY-MM-DD", e.Expires)
	}
	if limit := today.AddDate(0, 0, MaxExceptionDays); d.After(limit) {
		return fmt.Errorf("expires %s is more than %d days after today (%s); an exception is for a while, not for good: pick a date up to %s",
			e.Expires, MaxExceptionDays, today.Format(DateLayout), limit.Format(DateLayout))
	}
	return nil
}

func validateExceptionPath(p string) error {
	switch {
	case p == "":
		return fmt.Errorf("path is required")
	case strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || driveLetter.MatchString(p):
		return fmt.Errorf("path %q is absolute; write it relative to the top folder of the repository (to the scanned root outside a git repository)", p)
	case strings.Contains(p, `\`):
		return fmt.Errorf("path %q has a backslash; write it with forward slashes", p)
	case slices.Contains(strings.Split(p, "/"), ".."):
		return fmt.Errorf("path %q has a .. segment", p)
	case strings.ContainsAny(p, "*?"):
		return fmt.Errorf("path %q has a wildcard; paths are exact in this version", p)
	case path.Clean(p) != p:
		return fmt.Errorf("path %q is not in its clean form (%q); the scan reports it that way and an exception matches it exactly", p, path.Clean(p))
	}
	return nil
}

// Either lets a finding through when any of its parts does, asking them in
// order and stopping at the first that does. A part that does not accept a
// finding may still say why (its note) when no later part accepts it.
type Either []Known

// Take implements Known.
func (e Either) Take(fingerprint, file string) (known, note string) {
	for _, k := range e {
		kn, n := k.Take(fingerprint, file)
		if kn != "" {
			return kn, ""
		}
		note = cmp.Or(note, n)
	}
	return "", note
}
