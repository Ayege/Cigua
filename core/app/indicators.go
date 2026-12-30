package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Matching a skill with the feed of known malicious skills (ADR-0086). It
// runs beside the scanners, offline, on the feed that `cigua intel sync
// --indicators` left in the cache, and only ever adds findings.

const (
	// IndicatorSource is the source of the findings, and IndicatorCheck names
	// the comparison when it fails.
	IndicatorSource = "cigua-indicators"
	IndicatorCheck  = "skill-indicators"

	// maxIndicatorFile is the largest file of a skill that is compared, and
	// maxNearFile the largest whose likeness is computed.
	maxIndicatorFile = 8 << 20
	maxNearFile      = 1 << 20
	// maxAddressFindings bounds the address findings of one file.
	maxAddressFindings = 10
)

// SkillIndicators compares the skills under a scanned folder with the cached
// feed.
type SkillIndicators struct {
	Source ports.SkillSource
	Store  ports.IndicatorStore
}

// IndicatorRun is what a comparison gave: the findings, and what to tell the
// reader about the feed.
type IndicatorRun struct {
	Findings []domain.Finding
	Note     IndicatorNote
}

// IndicatorNote is what a scan says of the feed besides its findings. The
// notes of several paths add up to one, so that a run says it once however
// many skills it reads. It is for the person at the terminal: it belongs in no
// report and decides nothing.
type IndicatorNote struct {
	// why is set when skills were not compared.
	why string
	// feed names the feed that skills were compared with and size what is in
	// it; unread of their files were not compared, names are the first of them.
	feed, size     string
	skills, unread int
	names          []string
}

// Add takes in the note of another path of the same run.
func (n *IndicatorNote) Add(o IndicatorNote) {
	n.why = cmp.Or(n.why, o.why)
	if n.feed == "" {
		n.feed, n.size = o.feed, o.size
	}
	n.skills += o.skills
	n.unread += o.unread
	n.names = append(slices.Clone(n.names), o.names[:min(len(o.names), maxNamedLeft-len(n.names))]...)
}

// String is one line, and "" when there was no skill to compare.
func (n IndicatorNote) String() string {
	var parts []string
	if n.why != "" {
		parts = append(parts, n.why+": skills were checked by the rules alone, not against known malicious skills (docs/threat-intel.md)")
	}
	if n.feed != "" {
		parts = append(parts, fmt.Sprintf("%s: %s compared with %s", n.feed, count(n.skills, "skill"), n.size))
	}
	if n.unread > 0 {
		s := count(n.unread, "file") + " not compared (too large, unreadable, or past the listing's limit)"
		if len(n.names) > 0 {
			s += ", among them " + strings.Join(n.names, ", ")
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "; ")
}

// Run compares every skill under t.Ref. With no feed, one past its last day or
// one that cannot be read, nothing is compared and the note says so: a machine
// without a feed is not a failed scan. With a good feed, an error means that
// the skills could not be listed or read through, which fails the gate as a
// scanner that failed does.
func (uc *SkillIndicators) Run(ctx context.Context, t ports.ScanTarget, now time.Time) (IndicatorRun, error) {
	cache, cacheErr := uc.Store.Load(ctx)
	why := ""
	switch f := cache.Feed; {
	case cacheErr != nil:
		why = "the skill indicator feed in the cache cannot be read (" + domain.CleanJudgeText(cacheErr.Error(), 160) + ")"
	case f == nil:
		why = "there is no skill indicator feed in the cache"
	case f.Expired(now):
		why = fmt.Sprintf("the skill indicator feed of %s expired on %s and is not used", day(f.Issued), day(f.Expires))
	}
	skills, err := uc.Source.Skills(ctx, t.Ref)
	if why != "" {
		if err == nil && len(skills) == 0 {
			return IndicatorRun{}, nil
		}
		return IndicatorRun{Note: IndicatorNote{why: why}}, nil
	}
	if err != nil {
		return IndicatorRun{}, fmt.Errorf("the skills could not be listed: %w", err)
	}
	if len(skills) == 0 {
		return IndicatorRun{}, nil
	}
	m := indicatorMatch{src: uc.Source, index: newIndicatorIndex(*cache.Feed), root: cmp.Or(t.Root, t.Ref)}
	for _, s := range skills {
		if err := ctx.Err(); err != nil {
			return IndicatorRun{}, err
		}
		m.skill(ctx, s)
	}
	return IndicatorRun{Findings: m.findings, Note: IndicatorNote{skills: len(skills), unread: m.unread, names: m.unreadNames,
		feed: fmt.Sprintf("skill indicator feed %d of %s, good until %s", cache.Feed.Version, day(cache.Feed.Issued), day(cache.Feed.Expires)),
		size: fmt.Sprintf("%s of %s", count(len(cache.Feed.Indicators), "indicator"), count(cache.Feed.Campaigns(), "campaign"))}}, nil
}

func day(t time.Time) string { return t.UTC().Format(DateLayout) }

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// indicatorIndex is a feed by what a file is looked up with.
type indicatorIndex struct {
	version int64
	// exact holds the digests, hosts and URLs, by kind and value.
	exact map[domain.IndicatorKind]map[string]domain.Indicator
	near  []nearIndicator
}

type nearIndicator struct {
	sig domain.NearSignature
	domain.Indicator
}

func newIndicatorIndex(f domain.IndicatorFeed) indicatorIndex {
	x := indicatorIndex{version: f.Version, exact: map[domain.IndicatorKind]map[string]domain.Indicator{}}
	for _, i := range f.Indicators {
		if i.Kind == domain.IndicatorNearCopy {
			if sig, err := domain.ParseNearSignature(i.Value); err == nil {
				x.near = append(x.near, nearIndicator{sig, i})
			}
			continue
		}
		if x.exact[i.Kind] == nil {
			x.exact[i.Kind] = map[string]domain.Indicator{}
		}
		// Two campaigns can share a value: the first in the feed's order is named.
		if _, dup := x.exact[i.Kind][i.Value]; !dup {
			x.exact[i.Kind][i.Value] = i
		}
	}
	return x
}

func (x indicatorIndex) nearest(sig domain.NearSignature) (best nearIndicator, agree int) {
	for _, n := range x.near {
		if n.sig.Near(sig) {
			if a := n.sig.Agree(sig); a > agree {
				best, agree = n, a
			}
		}
	}
	return best, agree
}

type indicatorMatch struct {
	src         ports.SkillSource
	index       indicatorIndex
	root        string
	findings    []domain.Finding
	unread      int
	unreadNames []string
}

// skill compares one skill: whole first, and file by file when the whole is
// not a known copy.
func (m *indicatorMatch) skill(ctx context.Context, s domain.SkillRef) {
	whole := s.Unlisted == 0
	m.unread += s.Unlisted
	var digests []domain.SkillFileDigest
	var found []domain.Finding
	for _, f := range s.Files {
		if f.Link || f.Folder {
			continue // not part of a skill's digest, wherever it is computed
		}
		raw, err := m.src.Raw(ctx, s, f, maxIndicatorFile)
		if err != nil {
			whole = false
			if m.unread++; len(m.unreadNames) < maxNamedLeft {
				m.unreadNames = append(m.unreadNames, domain.CleanJudgeText(filepath.ToSlash(filepath.Join(s.Rel, f.Path)), 80))
			}
			continue
		}
		digests = append(digests, domain.DigestSkillFile(f.Path, raw))
		found = append(found, m.file(s, f, raw)...)
	}
	if whole {
		if i, ok := m.index.exact[domain.IndicatorSkillDigest][domain.SkillDigest(digests)]; ok {
			f := m.finding(i, domain.SeverityCritical, "this skill is an exact copy of a known malicious skill")
			f.Resource = domain.Resource{Kind: "skill", Name: s.Name, Location: skillLocation(m.root, s)}
			m.findings = append(m.findings, f)
			return
		}
	}
	m.findings = append(m.findings, found...)
}

// file compares one file: by its digests, else by likeness, and in both cases
// by the addresses that its code uses.
func (m *indicatorMatch) file(s domain.SkillRef, f domain.SkillFile, raw []byte) []domain.Finding {
	var out []domain.Finding
	add := func(fd domain.Finding, line int) {
		fd.Resource = domain.Resource{Kind: resourceFile, Name: filepath.Base(f.Path), Line: line,
			Location: filepath.ToSlash(filepath.Join(m.root, filepath.FromSlash(s.Rel), filepath.FromSlash(f.Path)))}
		out = append(out, fd)
	}
	exact := false
	for _, d := range domain.FileDigests(raw) {
		if i, ok := m.index.exact[domain.IndicatorFileDigest][d]; ok && !exact {
			exact = true
			add(m.finding(i, domain.SeverityCritical, "this file is an exact copy of a file of a known malicious skill"), 0)
		}
	}
	if !exact && len(m.index.near) > 0 && len(raw) <= maxNearFile {
		if sig, ok := domain.NewNearSignature(raw); ok {
			if n, agree := m.index.nearest(sig); agree > 0 {
				fd := m.finding(n.Indicator, domain.SeverityHigh, "this file is a near copy of a file of a known malicious skill")
				fd.Attributes["agree_of_64"] = fmt.Sprint(agree)
				add(fd, 0)
			}
		}
	}
	hosts, urls := m.index.exact[domain.IndicatorHost], m.index.exact[domain.IndicatorURL]
	if len(hosts)+len(urls) == 0 {
		return out
	}
	text, ok := domain.SkillText(raw)
	if !ok {
		return out
	}
	seen := map[string]bool{}
	known := func(kind domain.IndicatorKind, value string) bool {
		_, ok := m.index.exact[kind][value]
		return ok
	}
	usedAddresses(f.Path, string(text), known, func(kind domain.IndicatorKind, value string, line int) {
		if seen[value] || len(seen) >= maxAddressFindings {
			return
		}
		seen[value] = true
		fd := m.finding(m.index.exact[kind][value], domain.SeverityHigh, "code here uses an address of a known malicious skill, "+strings.ReplaceAll(value, ".", "[.]"))
		add(fd, line)
	})
	return out
}

// resourceFile is the kind of a finding that is about one file.
const resourceFile = "file"

// finding is a match. Its message starts with the campaign and the source,
// which a table that cuts long messages still shows. The
// message does not change with the feed's version, so that an exception for it
// holds after the next sync.
func (m *indicatorMatch) finding(i domain.Indicator, sev domain.Severity, what string) domain.Finding {
	return domain.Finding{DetectionID: domain.DetectionSkillIndicator, Severity: sev,
		Message: fmt.Sprintf("campaign %s, from %s: %s (first reported %s, %s)", i.Campaign, i.Origin.Name, what, i.Date, i.Origin.URL),
		Attributes: map[string]string{"indicator_kind": string(i.Kind), "indicator": i.Value, "campaign": i.Campaign, "first_reported": i.Date,
			"origin": i.Origin.Name, "origin_url": i.Origin.URL, "origin_licence": i.Origin.Licence, "feed_version": fmt.Sprint(m.index.version)}}
}

// The reasons a fetched feed is not taken. The last good one stays.
var (
	ErrFeedExpired  = errors.New("the feed is past its last day")
	ErrFeedFuture   = errors.New("the feed is dated in the future")
	ErrFeedRollback = errors.New("the feed is older than one seen before")
	ErrFeedForked   = errors.New("the feed has the version of one seen before and other contents")
	ErrFeedShrank   = errors.New("the feed lost more than a fifth of its indicators")
)

const (
	// feedClockSkew is how far ahead of this machine's clock a feed may be
	// dated.
	feedClockSkew = time.Hour
	// shrinkFloor is the size from which a feed that shrinks is suspect.
	shrinkFloor = 50
)

// SyncIndicators fetches the feed and keeps it when it is good.
type SyncIndicators struct {
	Source ports.IndicatorSource
	Store  ports.IndicatorStore
	Clock  ports.Clock
	// AllowShrink takes a feed that lost more than a fifth of its entries.
	AllowShrink bool
}

// Sync returns the feed now in the cache, and whether it is a new one. Every
// error leaves the cache as it was. A cache that cannot be read is an error as
// well: its marks are what a rollback is told by, so it is not written over.
func (uc *SyncIndicators) Sync(ctx context.Context) (feed domain.IndicatorFeed, changed bool, err error) {
	cache, err := uc.Store.Load(ctx)
	if err != nil {
		return feed, false, fmt.Errorf("the cached feed cannot be read, so an older one could not be told apart; remove it to start again: %w", err)
	}
	if feed, err = uc.Source.Fetch(ctx); err != nil {
		return feed, false, err
	}
	now := uc.Clock.Now()
	mark, seen := cache.Marks[feed.Signer]
	switch {
	case feed.Expired(now):
		return feed, false, fmt.Errorf("%w: %s", ErrFeedExpired, day(feed.Expires))
	case feed.Issued.After(now.Add(feedClockSkew)):
		return feed, false, fmt.Errorf("%w: %s", ErrFeedFuture, feed.Issued.UTC().Format(time.RFC3339))
	case seen && feed.Version < mark.Version:
		return feed, false, fmt.Errorf("%w: version %d after %d", ErrFeedRollback, feed.Version, mark.Version)
	case seen && feed.Version == mark.Version && feed.Digest != mark.Digest:
		return feed, false, fmt.Errorf("%w: version %d", ErrFeedForked, feed.Version)
	}
	if old := cache.Feed; old != nil && old.Signer == feed.Signer && !uc.AllowShrink &&
		len(old.Indicators) >= shrinkFloor && len(feed.Indicators)*5 < len(old.Indicators)*4 {
		return feed, false, fmt.Errorf("%w: %d after %d", ErrFeedShrank, len(feed.Indicators), len(old.Indicators))
	}
	changed = cache.Feed == nil || cache.Feed.Digest != feed.Digest
	marks := map[string]domain.FeedMark{}
	for signer, m := range cache.Marks {
		marks[signer] = m
	}
	marks[feed.Signer] = domain.FeedMark{Version: feed.Version, Digest: feed.Digest}
	return feed, changed, uc.Store.Save(ctx, domain.IndicatorCache{Feed: &feed, Synced: now, Marks: marks})
}

// CheckIndicator says why an indicator cannot be in a feed: a value that is
// not in the form it is compared in, or an address that many unrelated people
// share. The scanner checks a signed feed with it as well, so that a mistake or
// a stolen signing identity cannot make every skill that names github.com fail.
func CheckIndicator(i domain.Indicator) error {
	switch i.Kind {
	case domain.IndicatorSkillDigest, domain.IndicatorFileDigest:
		return domain.ParseDigest(i.Value)
	case domain.IndicatorNearCopy:
		_, err := domain.ParseNearSignature(i.Value)
		return err
	case domain.IndicatorHost, domain.IndicatorURL:
		return checkAddress(i.Kind, i.Value)
	}
	return fmt.Errorf("unknown kind %q (want one of %v)", i.Kind, slices.Clone(domain.IndicatorKinds))
}
