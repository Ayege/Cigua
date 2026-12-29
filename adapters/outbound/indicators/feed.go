// Package indicators implements ports.IndicatorSource and
// ports.IndicatorStore (ADR-0086): the feed of known malicious skills as a
// file, its signature, and the copy that a machine keeps for its scans.
package indicators

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

const (
	// Schema names the form of the feed file. Another form gets another
	// name, and a scanner that does not know it refuses the feed.
	Schema = "cigua-skill-indicators/v1"
	// MaxFeedBytes bounds the file, and maxIndicators its entries.
	MaxFeedBytes  = 32 << 20
	maxIndicators = 200_000
	maxTextLen    = 300
)

// feedJSON is the file. An indicator names its origin by its place in Origins,
// so that ten thousand entries of one data set do not repeat its address.
type feedJSON struct {
	Schema     string          `json:"schema"`
	Version    int64           `json:"version"`
	Issued     string          `json:"issued"`
	Expires    string          `json:"expires"`
	Origins    []originJSON    `json:"origins"`
	Indicators []indicatorJSON `json:"indicators"`
}

type originJSON struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Licence string `json:"licence"`
}

type indicatorJSON struct {
	Kind     string `json:"kind"`
	Value    string `json:"value"`
	Campaign string `json:"campaign"`
	Date     string `json:"date"`
	Origin   int    `json:"origin"`
}

// Marshal writes the feed in its one form: the origins and the indicators in
// order, no spaces, times in UTC to the second, and a line break at the end.
// The same feed gives the same bytes. It refuses what Parse would.
func Marshal(f domain.IndicatorFeed) ([]byte, error) {
	b, err := render(f)
	if err != nil {
		return nil, err
	}
	if _, err := Parse(b); err != nil {
		return nil, err
	}
	return b, nil
}

func render(f domain.IndicatorFeed) ([]byte, error) {
	out := feedJSON{Schema: Schema, Version: f.Version, Issued: f.Issued.UTC().Format(time.RFC3339), Expires: f.Expires.UTC().Format(time.RFC3339),
		Origins: []originJSON{}, Indicators: []indicatorJSON{}}
	for _, i := range f.Indicators {
		out.Origins = append(out.Origins, originJSON(i.Origin))
	}
	slices.SortFunc(out.Origins, compareOrigins)
	out.Origins = slices.Compact(out.Origins)
	sorted := slices.Clone(f.Indicators)
	slices.SortFunc(sorted, domain.Indicator.Compare)
	for _, i := range sorted {
		at, _ := slices.BinarySearchFunc(out.Origins, originJSON(i.Origin), compareOrigins)
		out.Indicators = append(out.Indicators, indicatorJSON{Kind: string(i.Kind), Value: i.Value, Campaign: i.Campaign, Date: i.Date, Origin: at})
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func compareOrigins(a, b originJSON) int {
	if c := strings.Compare(a.Name, b.Name); c != 0 {
		return c
	}
	if c := strings.Compare(a.URL, b.URL); c != 0 {
		return c
	}
	return strings.Compare(a.Licence, b.Licence)
}

// campaignID is what names a campaign: it ends up in reports and in terminals.
var campaignID = regexp.MustCompile(`^[a-z0-9]+(?:[-.][a-z0-9]+)*$`)

// Parse reads a feed and refuses one that is not exactly what Marshal writes
// for the same contents: a cut file, a second value after the first, a key
// that is there twice or that this version does not know, an entry out of
// order or there twice, a value that is not in the form it is compared in, and
// an address that many unrelated people share (app.CheckIndicator).
func Parse(b []byte) (domain.IndicatorFeed, error) {
	var f domain.IndicatorFeed
	if len(b) > MaxFeedBytes {
		return f, fmt.Errorf("the feed is larger than %d bytes", MaxFeedBytes)
	}
	var in feedJSON
	if err := json.Unmarshal(b, &in); err != nil {
		return f, fmt.Errorf("the feed is not whole JSON: %w", err)
	}
	if in.Schema != Schema {
		return f, fmt.Errorf("the feed has the schema %.40q, and this version of Cigua reads %q", in.Schema, Schema)
	}
	var err error
	if f.Issued, err = parseTime(in.Issued); err != nil {
		return f, fmt.Errorf("issued: %w", err)
	}
	if f.Expires, err = parseTime(in.Expires); err != nil {
		return f, fmt.Errorf("expires: %w", err)
	}
	switch {
	case in.Version <= 0:
		return f, errors.New("the feed has no version")
	case !f.Expires.After(f.Issued):
		return f, errors.New("the feed expires before it is issued")
	case len(in.Indicators) == 0:
		return f, errors.New("the feed has no indicators")
	case len(in.Indicators) > maxIndicators:
		return f, fmt.Errorf("the feed has more than %d indicators", maxIndicators)
	}
	f.Version = in.Version
	for i, o := range in.Origins {
		if !plain(o.Name) || !plain(o.URL) || !plain(o.Licence) || !strings.HasPrefix(o.URL, "https://") {
			return f, fmt.Errorf("origin %d needs a name, an https address and a licence, in plain characters", i)
		}
	}
	f.Indicators = make([]domain.Indicator, len(in.Indicators))
	for n, x := range in.Indicators {
		i := domain.Indicator{Kind: domain.IndicatorKind(x.Kind), Value: x.Value, Campaign: x.Campaign, Date: x.Date}
		if x.Origin < 0 || x.Origin >= len(in.Origins) {
			return f, fmt.Errorf("indicator %d names no origin", n)
		}
		i.Origin = domain.IndicatorOrigin(in.Origins[x.Origin])
		if err := CheckEntry(i); err != nil {
			return f, fmt.Errorf("indicator %d: %w", n, err)
		}
		if n > 0 && f.Indicators[n-1].Compare(i) >= 0 {
			return f, fmt.Errorf("indicator %d is out of order or there twice", n)
		}
		f.Indicators[n] = i
	}
	again, err := render(f)
	if err != nil || !bytes.Equal(again, b) {
		return f, errors.New("the feed is not in its one form (a key twice or unknown, spaces, or an origin that nothing names)")
	}
	h := sha256.Sum256(b)
	f.Digest = "sha256:" + hex.EncodeToString(h[:])
	return f, nil
}

// CheckEntry says why an indicator cannot be in a feed.
func CheckEntry(i domain.Indicator) error {
	if !campaignID.MatchString(i.Campaign) || len(i.Campaign) > 80 {
		return fmt.Errorf("the campaign %.90q is not lower-case letters, digits, dots and hyphens", i.Campaign)
	}
	if d, err := time.Parse(time.DateOnly, i.Date); err != nil || d.Format(time.DateOnly) != i.Date {
		return fmt.Errorf("the date %.20q is not YYYY-MM-DD", i.Date)
	}
	return app.CheckIndicator(i)
}

func parseTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.UTC().Format(time.RFC3339) != s {
		return time.Time{}, fmt.Errorf("%.40q is not a time in UTC to the second", s)
	}
	return t.UTC(), nil
}

// plain is a short text of visible ASCII characters and spaces: it is printed
// to terminals and put in reports.
func plain(s string) bool {
	return s != "" && len(s) <= maxTextLen && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' })
}
