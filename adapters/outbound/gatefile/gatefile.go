// Package gatefile reads and writes the files that tell the CI gate what to
// let through: the baseline (written by cigua baseline, read by every scan)
// and the exceptions (written by hand), and measures the files a baseline
// entry stands for.
package gatefile

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// BaselineVersion is the version of the baseline file's layout.
const BaselineVersion = 1

type baselineFile struct {
	Version  int                 `json:"version"`
	Findings []app.BaselineEntry `json:"findings"`
}

var (
	hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ParseBaseline reads a baseline file. A file this version cannot read
// exactly is refused, never read in part: an entry that was skipped would
// make its finding new, and an entry that was misread could accept the wrong
// one.
func ParseBaseline(data []byte) ([]app.BaselineEntry, error) {
	var f baselineFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		if startsWith(data, '[') {
			return nil, errors.New("baseline: the file is a bare JSON list; " + baselineForm)
		}
		return nil, fmt.Errorf("baseline: %w; %s", err, baselineForm)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("baseline: data after the JSON document")
	}
	if f.Version != BaselineVersion {
		return nil, fmt.Errorf("baseline: version %d is not supported (this cigua reads version %d); write it again with cigua baseline", f.Version, BaselineVersion)
	}
	for i, e := range f.Findings {
		switch {
		case !hex32.MatchString(e.Fingerprint):
			return nil, fmt.Errorf("baseline: findings[%d]: fingerprint %q is not 32 lowercase hex digits", i, e.Fingerprint)
		case e.SHA256 != "" && !hex64.MatchString(e.SHA256):
			return nil, fmt.Errorf("baseline: findings[%d]: sha256 %q is not 64 lowercase hex digits", i, e.SHA256)
		}
	}
	return f.Findings, nil
}

// MarshalBaseline writes entries as a baseline file: sorted, indented and
// ended by a newline, so that the same findings give the same bytes and a
// change to the baseline reads well in a diff.
func MarshalBaseline(entries []app.BaselineEntry) ([]byte, error) {
	es := slices.Clone(entries)
	slices.SortStableFunc(es, func(a, b app.BaselineEntry) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.ID, b.ID), cmp.Compare(a.Fingerprint, b.Fingerprint),
			cmp.Compare(a.SHA256, b.SHA256), cmp.Compare(a.Message, b.Message))
	})
	if es == nil {
		es = []app.BaselineEntry{}
	}
	b, err := json.MarshalIndent(baselineFile{Version: BaselineVersion, Findings: es}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// exceptionsForm says what an exceptions file looks like, for the errors of
// one that does not.
const exceptionsForm = "the file must have a top-level `exceptions:` key holding a list of entries, each with id, path, reason, owner and expires (docs/guides/02-scan-in-ci.md step 10, docs/adr/0076-ci-baseline-exceptions-new-only.md)"

// baselineForm is the same for a baseline.
const baselineForm = "the file must be a JSON object {\"version\": 1, \"findings\": [...]} as cigua baseline writes it; write it again with cigua baseline"

// startsWith is whether the first byte of b that is not white space is c.
func startsWith(b []byte, c byte) bool {
	b = bytes.TrimSpace(b)
	return len(b) > 0 && b[0] == c
}

// ParseExceptions reads an exceptions file and refuses it, naming the entry,
// unless every entry is complete and valid on the day of the scan
// (app.ValidateExceptions). Keys it does not know are refused too: a
// misspelt "fingerprnt" would otherwise widen an exception to the whole file.
func ParseExceptions(data []byte, cat *domain.Catalog, today time.Time) ([]app.Exception, error) {
	var f struct {
		Exceptions []app.Exception `json:"exceptions"`
	}
	if err := yaml.UnmarshalStrict(data, &f); err != nil {
		if j, jerr := yaml.YAMLToJSON(data); jerr == nil && startsWith(j, '[') {
			return nil, errors.New("exceptions: the file is a bare list; " + exceptionsForm)
		}
		return nil, fmt.Errorf("exceptions: %w; %s", err, exceptionsForm)
	}
	if err := app.ValidateExceptions(f.Exceptions, cat, today); err != nil {
		return nil, err
	}
	return f.Exceptions, nil
}

// SHA256 is the hex SHA-256 of the bytes of the file at path, or "" when it
// is not a file that can be read: a folder, or one that is gone.
func SHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return ""
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Created is the day the file at path was created, YYYY-MM-DD in UTC, where
// the system keeps it (macOS and Windows), and the day it was last written
// where it does not (Linux file systems report no creation time to the
// standard library). It is for the people who read a baseline and is never
// compared. "" when the file cannot be read.
func Created(path string) string {
	st, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return birth(st).UTC().Format(app.DateLayout)
}

// Keep is the baseline entries as written before, so that a baseline written
// again keeps each entry's creation day (a fresh checkout dates every file
// from the checkout). An entry is kept by its fingerprint and file digest.
func Keep(old []app.BaselineEntry) map[[2]string]string {
	m := map[[2]string]string{}
	for _, e := range old {
		if e.Created != "" && !strings.HasPrefix(e.Created, "0001") {
			m[[2]string{e.Fingerprint, e.SHA256}] = e.Created
		}
	}
	return m
}
