package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/outbound/indicators"
	"github.com/ayege/cigua/adapters/outbound/skillsource"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// record is what one source says of one campaign.
type record struct {
	Campaign string `json:"campaign"`
	// Date is the day on which this source first reported the campaign.
	Date   string       `json:"date"`
	Source recordSource `json:"source"`
	// Indicators have a value in the form of the feed; an address may be
	// written as a report writes it.
	Indicators []recordEntry `json:"indicators"`
}

type recordSource struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Licence string `json:"licence"`
}

type recordEntry struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

const (
	// computedHere stands where a licence would: the digests were computed by
	// this command from files of a public repository, which the source's
	// address names. Only digests can have it; an address is somebody's
	// finding.
	computedHere = "computed-by-cigua"
	maxFile      = 8 << 20
)

// licences are the ones a feed may pass on, by SPDX id, as the maintainer
// decided in ADR-0086.
var licences = []string{"Apache-2.0", "MIT", "CC0-1.0"}

// closedSources may not be taken in whatever licence a record states: their
// terms were read, and do not allow it.
var closedSources = []string{"malskillbench", "abuse.ch"}

// licenceName is a file that near copies are found of everywhere: they were
// every match between harmless skills of different repositories when the
// scheme was measured.
var licenceName = regexp.MustCompile(`(?i)(?:^|[-_. ])(?:licen[cs]es?|notices?|copying|ofl|patents)(?:$|[-_. ])`)

func readRecords(dir string) ([]record, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%s holds no record (*.json): there is nothing to publish", dir)
	}
	var out []record
	for _, n := range names {
		b, err := os.ReadFile(n) // #nosec G703 -- a record in the folder the person who runs this names
		if err != nil {
			return nil, err
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		var r record
		if err := dec.Decode(&r); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: more than one record", n)
		}
		if err := r.check(); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// check refuses a record whose source may not be passed on.
func (r record) check() error {
	if len(r.Indicators) == 0 {
		return errors.New("no indicators")
	}
	named := strings.ToLower(r.Source.Name + " " + r.Source.URL)
	for _, c := range closedSources {
		if strings.Contains(named, c) {
			return fmt.Errorf("the source is %s, whose terms do not allow passing its data on", c)
		}
	}
	if r.Source.Licence == computedHere {
		for _, e := range r.Indicators {
			if k := domain.IndicatorKind(e.Kind); k == domain.IndicatorHost || k == domain.IndicatorURL {
				return fmt.Errorf("an address (%s) is not computed here: it needs a source with a licence", e.Value)
			}
		}
		return nil
	}
	if !slices.Contains(licences, r.Source.Licence) {
		return fmt.Errorf("the licence %q is not one that a feed may pass on: want one of %s, or %s for digests computed from a public repository", r.Source.Licence, strings.Join(licences, ", "), computedHere)
	}
	return nil
}

// buildFeed joins the records. An indicator that two records of one campaign
// have is kept once, from the earlier report.
func buildFeed(rs []record, before string) (domain.IndicatorFeed, error) {
	var f domain.IndicatorFeed
	if before != "" {
		if _, err := time.Parse(time.DateOnly, before); err != nil {
			return f, fmt.Errorf("-before: %w", err)
		}
	}
	for _, r := range rs {
		// By the day of this record, not of the campaign: what a second source
		// added after the cut-off was not known at the cut-off.
		if before != "" && r.Date >= before {
			continue
		}
		for n, e := range r.Indicators {
			i := domain.Indicator{Kind: domain.IndicatorKind(e.Kind), Value: e.Value, Campaign: r.Campaign, Date: r.Date, Origin: domain.IndicatorOrigin(r.Source)}
			if i.Kind == domain.IndicatorHost || i.Kind == domain.IndicatorURL {
				kind, value, err := app.NormalizeIndicatorAddress(e.Value)
				if err != nil {
					return f, fmt.Errorf("campaign %s, indicator %d: %w", r.Campaign, n, err)
				}
				if kind != i.Kind {
					return f, fmt.Errorf("campaign %s, indicator %d: %q is a %s, not a %s", r.Campaign, n, e.Value, kind, i.Kind)
				}
				i.Value = value
			}
			if err := indicators.CheckEntry(i); err != nil {
				return f, fmt.Errorf("campaign %s, indicator %d: %w", r.Campaign, n, err)
			}
			f.Indicators = append(f.Indicators, i)
		}
	}
	slices.SortStableFunc(f.Indicators, func(a, b domain.Indicator) int {
		if c := a.Compare(b); c != 0 {
			return c
		}
		return strings.Compare(a.Date+a.Origin.Name, b.Date+b.Origin.Name)
	})
	f.Indicators = slices.CompactFunc(f.Indicators, func(a, b domain.Indicator) bool { return a.Compare(b) == 0 })
	return f, nil
}

// skillFile is one file of a skill that was read.
type skillFile struct {
	skill, path string
	raw         []byte
}

// eachSkill reads every skill under dir as the scanner does, and calls use
// with its files. A file that cannot be read is an error: a digest of the rest
// would be another skill's.
func eachSkill(ctx context.Context, dir string, use func(s domain.SkillRef, files []skillFile) error) error {
	src := skillsource.Source{MaxEntries: 5_000_000}
	skills, err := src.Skills(ctx, dir)
	if err != nil {
		return err
	}
	if len(skills) == 0 {
		return fmt.Errorf("%s holds no skill (a folder with a SKILL.md)", dir)
	}
	for _, s := range skills {
		if s.Unlisted > 0 {
			return fmt.Errorf("%s has more files than a scan lists", s.Dir)
		}
		var files []skillFile
		for _, f := range s.Files {
			if f.Link || f.Folder {
				continue
			}
			if f.Size > maxFile {
				return fmt.Errorf("%s in %s is larger than a scan compares", f.Path, s.Dir)
			}
			raw, err := src.Raw(ctx, s, f, maxFile)
			if err != nil {
				return fmt.Errorf("%s in %s: %w", f.Path, s.Dir, err)
			}
			files = append(files, skillFile{s.Dir, f.Path, raw})
		}
		if err := use(s, files); err != nil {
			return err
		}
	}
	return nil
}

func digestOf(files []skillFile) string {
	ds := make([]domain.SkillFileDigest, len(files))
	for i, f := range files {
		ds[i] = domain.DigestSkillFile(f.path, f.raw)
	}
	return domain.SkillDigest(ds)
}

// matchAny says that a path under a skill, or its last element, matches one of
// the patterns.
func matchAny(patterns []string, p string) bool {
	return slices.ContainsFunc(patterns, func(g string) bool {
		a, _ := path.Match(g, p)
		b, _ := path.Match(g, path.Base(p))
		return a || b
	})
}

func runRecord(ctx context.Context, fs *flag.FlagSet, args []string, out io.Writer) error {
	var r record
	fs.StringVar(&r.Campaign, "campaign", "", "campaign id: lower-case letters, digits, dots and hyphens, required")
	fs.StringVar(&r.Date, "date", "", "day on which the source first reported the campaign, YYYY-MM-DD, required")
	fs.StringVar(&r.Source.Name, "source", "", "name of the source, with the commit of a repository, required")
	fs.StringVar(&r.Source.URL, "source-url", "", "https address of the source, required")
	fs.StringVar(&r.Source.Licence, "licence", "", "SPDX id of the source's licence, or "+computedHere+", required")
	to := fs.String("o", "", "record file to write, required")
	var payload, own, address list
	fs.Var(&payload, "payload", "pattern of the files that carry the harm (a path under the skill or a file name): each gets a digest (repeatable)")
	fs.Var(&own, "own", "pattern of the files whose text the campaign wrote itself: each gets a digest and a near-copy signature. Never a genuine file that the campaign only added a few lines to: the genuine one would match as well (repeatable)")
	fs.Var(&address, "address", "host or URL that the campaign has to itself (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *to == "" || fs.NArg() == 0 {
		return errors.New("usage: record -campaign ID -date DAY -source NAME -source-url URL -licence ID [-payload PATTERN]... [-own PATTERN]... [-address ADDRESS]... -o FILE SKILL-DIR, and more folders after it")
	}
	add := func(kind domain.IndicatorKind, v string) {
		if e := (recordEntry{string(kind), v}); !slices.Contains(r.Indicators, e) {
			r.Indicators = append(r.Indicators, e)
		}
	}
	used := false
	for _, dir := range fs.Args() {
		err := eachSkill(ctx, dir, func(_ domain.SkillRef, files []skillFile) error {
			add(domain.IndicatorSkillDigest, digestOf(files))
			for _, f := range files {
				near := matchAny(own, f.path)
				if !near && !matchAny(payload, f.path) {
					continue
				}
				if licenceName.MatchString(path.Base(f.path)) {
					return fmt.Errorf("%s in %s is a licence text, which thousands of skills have", f.path, f.skill)
				}
				used = true
				if ds := domain.FileDigests(f.raw); len(ds) > 0 {
					add(domain.IndicatorFileDigest, ds[0])
				}
				if sig, ok := domain.NewNearSignature(f.raw); ok && near {
					add(domain.IndicatorNearCopy, sig.String())
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	if len(payload)+len(own) > 0 && !used {
		return fmt.Errorf("no file matches %s", strings.Join(slices.Concat(payload, own), ", "))
	}
	for _, a := range address {
		kind, v, err := app.NormalizeIndicatorAddress(a)
		if err != nil {
			return err
		}
		add(kind, v)
	}
	if err := r.check(); err != nil {
		return err
	}
	if _, err := buildFeed([]record{r}, ""); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*to, append(b, '\n'), 0o644); err != nil { // #nosec G306 G703 -- digests, for the repository
		return err
	}
	fmt.Fprintf(out, "%s: %d indicators\n", *to, len(r.Indicators))
	return nil
}
