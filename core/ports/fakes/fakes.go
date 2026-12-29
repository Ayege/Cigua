package fakes

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Clock is a fixed clock.
type Clock struct{ T time.Time }

func (c Clock) Now() time.Time { return c.T }

// IDGen returns "id-1", "id-2", ...
type IDGen struct {
	mu sync.Mutex
	n  int
}

func (g *IDGen) NewID() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n++
	return fmt.Sprintf("id-%d", g.n)
}

// DetectorFunc implements one fake detector.
type DetectorFunc func(ctx context.Context, c domain.Content) (ports.DetectResult, error)

// Detectors is a fake DetectorRunner.
type Detectors struct {
	Refs  []ports.DetectorRef
	Funcs map[string]DetectorFunc
}

func (d *Detectors) Detectors() []ports.DetectorRef { return d.Refs }

func (d *Detectors) Detect(ctx context.Context, name string, c domain.Content) (ports.DetectResult, error) {
	f, ok := d.Funcs[name]
	if !ok {
		return ports.DetectResult{}, fmt.Errorf("no detector %q", name)
	}
	return f(ctx, c)
}

// Scanners is a fake ScannerRunner.
type Scanners struct {
	Refs    []ports.ScannerRef
	Results map[string][]domain.Finding
	Errs    map[string]error
}

func (s *Scanners) Scanners() []ports.ScannerRef { return s.Refs }

func (s *Scanners) Scan(_ context.Context, name string, _ ports.ScanTarget) ([]domain.Finding, error) {
	return s.Results[name], s.Errs[name]
}

// UnreadFiles is a fake ports.UnreadFiles: it answers with Files, or Err, and
// records the claims it was asked with. When ByClaims is set, it answers with
// what ByClaims returns for the claims instead.
type UnreadFiles struct {
	Files    []domain.UnreadFile
	ByClaims func(claims []domain.ReadClaim) []domain.UnreadFile
	Err      error
	Roots    []string
	Claims   []domain.ReadClaim
}

func (u *UnreadFiles) Unread(_ context.Context, root string, _ []domain.ModelFormat, claims []domain.ReadClaim, limit int) ([]domain.UnreadFile, int, error) {
	u.Roots, u.Claims = append(u.Roots, root), claims
	all := u.Files
	if u.ByClaims != nil {
		all = u.ByClaims(claims)
	}
	files := all
	if limit < len(files) {
		files = files[:limit]
	}
	return files, len(all), u.Err
}

// Policy is a fake PolicyDecider driven by a function per rule.
type Policy struct {
	Rules map[string]func(input map[string]any) domain.Decision
	Calls []PolicyCall
	Err   error
	mu    sync.Mutex
}

// PolicyCall records one Decide call.
type PolicyCall struct {
	Rule  string
	Input map[string]any
}

func (p *Policy) Decide(_ context.Context, rule string, input map[string]any) (domain.Decision, error) {
	p.mu.Lock()
	p.Calls = append(p.Calls, PolicyCall{rule, input})
	p.mu.Unlock()
	if p.Err != nil {
		return domain.Decision{}, p.Err
	}
	f, ok := p.Rules[rule]
	if !ok {
		return domain.Decision{}, fmt.Errorf("no rule %q", rule)
	}
	return f(input), nil
}

// Publisher collects published findings.
type Publisher struct {
	mu       sync.Mutex
	Findings []domain.Finding
}

func (p *Publisher) Publish(_ context.Context, fs ...domain.Finding) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Findings = append(p.Findings, fs...)
	return nil
}

// Assets is an in-memory AssetStore. Replace returns Err, when set, and
// stores nothing.
type Assets struct {
	Err  error
	mu   sync.Mutex
	byID map[string]domain.Asset
}

func (a *Assets) Replace(_ context.Context, as []domain.Asset, complete bool) ([]domain.Asset, error) {
	if a.Err != nil {
		return nil, a.Err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if complete {
		clear(a.byID)
	}
	for _, x := range as {
		put(&a.byID, x.ID, x)
	}
	return slices.Clone(as), nil
}

// List returns the stored assets, sorted by id.
func (a *Assets) List(context.Context) ([]domain.Asset, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return sortedValues(a.byID, func(x domain.Asset) string { return x.ID }), nil
}

var _ ports.AssetStore = (*Assets)(nil)

// put sets (*m)[k] = v, making the map on first use.
func put[V any](m *map[string]V, k string, v V) {
	if *m == nil {
		*m = map[string]V{}
	}
	(*m)[k] = v
}

// sortedValues returns the values of m sorted by key (never nil).
func sortedValues[V any](m map[string]V, key func(V) string) []V {
	out := make([]V, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return key(out[i]) < key(out[j]) })
	return out
}

// Source is a fake InventorySource.
type Source struct {
	N      string
	Assets []domain.Asset
	Err    error
}

func (s Source) Name() string { return s.N }
func (s Source) Discover(context.Context) ([]domain.Asset, error) {
	return s.Assets, s.Err
}

// PartialSource is a fake PartialInventorySource.
type PartialSource struct {
	Source
	Unread []domain.UnreadInput
}

func (s PartialSource) DiscoverPartial(context.Context) ([]domain.Asset, []domain.UnreadInput, error) {
	return s.Assets, s.Unread, s.Err
}

// Target is a fake TargetAdapter that answers with Reply(conversation).
type Target struct {
	N     string
	Reply func(conv []domain.Turn) (string, error)
}

func (t Target) Name() string { return t.N }
func (t Target) Send(_ context.Context, conv []domain.Turn) (string, error) {
	return t.Reply(conv)
}

// Trust is an in-memory TrustStore.
type Trust struct {
	mu sync.Mutex
	m  map[string]domain.TrustDecision
}

func (t *Trust) Get(_ context.Context, digest string) (domain.TrustDecision, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	d, ok := t.m[digest]
	return d, ok, nil
}

func (t *Trust) Put(_ context.Context, d domain.TrustDecision) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	put(&t.m, d.Digest, d)
	return nil
}

func (t *Trust) List(context.Context) ([]domain.TrustDecision, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return sortedValues(t.m, func(d domain.TrustDecision) string { return d.Digest }), nil
}

// Signer is a fake AttestationSigner: "signs" by tagging; verifies the tag.
type Signer struct{ Key string }

func (s Signer) Sign(_ context.Context, st domain.Statement) (domain.Envelope, error) {
	return domain.Envelope{PayloadType: "application/vnd.in-toto+json", Payload: []byte(st.PredicateType),
		Signatures: []domain.Signature{{KeyID: s.Key, Sig: []byte("ok")}}}, nil
}

func (s Signer) Verify(_ context.Context, e domain.Envelope) (domain.Statement, error) {
	if len(e.Signatures) == 0 || e.Signatures[0].KeyID != s.Key {
		return domain.Statement{}, errors.New("bad signature")
	}
	return domain.Statement{PredicateType: string(e.Payload)}, nil
}

// Approvals is an in-memory ApprovalStore. Like the real stores it gives
// every write a new Version and refuses an Update whose Version is not the
// stored one, or a Create of an id that exists (ports.ErrConflict), so
// use-case tests see conflicts; Create admits a pending approval by
// ports.AdmitApproval.
type Approvals struct {
	mu  sync.Mutex
	m   map[string]domain.Approval
	rev int
}

func (a *Approvals) Create(_ context.Context, x domain.Approval, now time.Time, perAgent int) (domain.Approval, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.m[x.ID]; ok {
		return x, fmt.Errorf("%w: approval %s exists", ports.ErrConflict, x.ID)
	}
	if got, err := ports.AdmitApproval(x, now, perAgent, a.matching(func(y domain.Approval) bool { return y.Agent == x.Agent })); err != nil {
		return got, err
	}
	a.put(x)
	return a.m[x.ID], nil
}

// put stores x under a new version. The caller holds mu.
func (a *Approvals) put(x domain.Approval) {
	a.rev++
	x.Version = strconv.Itoa(a.rev)
	put(&a.m, x.ID, x)
}

func (a *Approvals) Get(_ context.Context, id string) (domain.Approval, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	x, ok := a.m[id]
	return x, ok, nil
}

func (a *Approvals) FindByHash(_ context.Context, h string) ([]domain.Approval, error) {
	return a.where(func(x domain.Approval) bool { return x.CallHash == h }), nil
}

// Update is a compare-and-swap on Version.
func (a *Approvals) Update(_ context.Context, x domain.Approval) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if cur, ok := a.m[x.ID]; !ok || x.Version == "" || x.Version != cur.Version {
		return fmt.Errorf("%w: approval %s", ports.ErrConflict, x.ID)
	}
	a.put(x)
	return nil
}

func (a *Approvals) List(_ context.Context, st domain.ApprovalStatus) ([]domain.Approval, error) {
	return a.where(func(x domain.Approval) bool { return st == "" || x.Status == st }), nil
}

// where returns the approvals that match keep, oldest first.
func (a *Approvals) where(keep func(domain.Approval) bool) []domain.Approval {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.matching(keep)
}

// matching is where for a caller that holds mu.
func (a *Approvals) matching(keep func(domain.Approval) bool) []domain.Approval {
	var out []domain.Approval
	for _, x := range a.m {
		if keep(x) {
			out = append(out, x)
		}
	}
	return domain.SortApprovals(out)
}

// PrunedApprovals is Approvals that also prunes (ports.ApprovalPruner), as
// the real stores do. Sweeps counts the Prune calls.
type PrunedApprovals struct {
	Approvals
	Sweeps int
}

func (a *PrunedApprovals) Prune(_ context.Context, drop func(domain.Approval) bool) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Sweeps++
	n := 0
	for id, x := range a.m {
		if drop(x) {
			delete(a.m, id)
			n++
		}
	}
	return n, nil
}

var _ ports.ApprovalPruner = (*PrunedApprovals)(nil)

// Grants is an in-memory GrantStore: what guard replicas share. Use is
// an atomic claim, as the real stores make it. Err, when set, fails every
// call.
type Grants struct {
	mu     sync.Mutex
	grants []domain.Grant
	uses   map[ports.GrantUse]*grantUse
	Err    error
}

type grantUse struct {
	calls int
	first time.Time
}

func (g *Grants) Create(_ context.Context, x domain.Grant) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.Err != nil {
		return g.Err
	}
	g.grants = append(g.grants, x)
	return nil
}

func (g *Grants) List(_ context.Context, now time.Time) ([]domain.Grant, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.Err != nil {
		return nil, g.Err
	}
	var out []domain.Grant
	for _, x := range g.grants {
		if now.Before(x.ExpiresAt) {
			out = append(out, x)
		}
	}
	return out, nil
}

func (g *Grants) Use(_ context.Context, u ports.GrantUse, maxCalls int, ttl time.Duration, now time.Time) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.Err != nil {
		return false, g.Err
	}
	c, ok := g.uses[u]
	switch {
	case !ok:
		if g.uses == nil {
			g.uses = map[ports.GrantUse]*grantUse{}
		}
		g.uses[u] = &grantUse{calls: 1, first: now}
		return true, nil
	case maxCalls > 0 && c.calls >= maxCalls, ttl > 0 && now.Sub(c.first) > ttl:
		return false, nil
	}
	c.calls++
	return true, nil
}

func (g *Grants) Uses(_ context.Context, u ports.GrantUse) (int, time.Time, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.Err != nil {
		return 0, time.Time{}, g.Err
	}
	if c, ok := g.uses[u]; ok {
		return c.calls, c.first, nil
	}
	return 0, time.Time{}, nil
}

var _ ports.GrantStore = (*Grants)(nil)

// Scorecards is an in-memory ScorecardStore.
type Scorecards struct {
	mu    sync.Mutex
	Cards []domain.Scorecard
}

func (s *Scorecards) Put(_ context.Context, c domain.Scorecard) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Cards = append(s.Cards, c)
	return nil
}

func (s *Scorecards) Latest(_ context.Context, detector, suite string) (domain.Scorecard, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best domain.Scorecard
	found := false
	for _, c := range s.Cards {
		if c.Detector == detector && c.Suite == suite && (!found || !c.Created.Before(best.Created)) {
			best, found = c, true
		}
	}
	return best, found, nil
}

func (s *Scorecards) List(context.Context) ([]domain.Scorecard, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]domain.Scorecard(nil), s.Cards...), nil
}

var _ ports.ScorecardStore = (*Scorecards)(nil)

// Advisories is an in-memory AdvisorySource and AdvisoryStore.
type Advisories struct {
	mu   sync.Mutex
	Advs []domain.Advisory
	Err  error
	// Queries records the package refs passed to Query.
	Queries [][]domain.PackageRef
}

func (a *Advisories) Name() string { return "fake" }

// Query returns the stored advisories that affect any queried package
// (every advisory of the package when the version is empty).
func (a *Advisories) Query(_ context.Context, pkgs []domain.PackageRef) ([]domain.Advisory, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Queries = append(a.Queries, pkgs)
	if a.Err != nil {
		return nil, a.Err
	}
	var out []domain.Advisory
	for _, adv := range a.Advs {
		for _, p := range pkgs {
			hit := false
			for _, ap := range adv.Affected {
				if domain.PackageKey(ap.Ecosystem, ap.Name) == p.Key() {
					hit = p.Version == "" || func() bool { ok, _ := adv.Affects(p); return ok }()
				}
			}
			if hit {
				out = append(out, adv)
				break
			}
		}
	}
	return out, nil
}

func (a *Advisories) Put(_ context.Context, advs ...domain.Advisory) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, n := range advs {
		replaced := false
		for i := range a.Advs {
			if a.Advs[i].ID == n.ID {
				a.Advs[i], replaced = n, true
			}
		}
		if !replaced {
			a.Advs = append(a.Advs, n)
		}
	}
	return nil
}

func (a *Advisories) List(context.Context) ([]domain.Advisory, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]domain.Advisory(nil), a.Advs...), nil
}

var (
	_ ports.AdvisorySource = (*Advisories)(nil)
	_ ports.AdvisoryStore  = (*Advisories)(nil)
)

// ExtractorFunc implements one fake extractor.
type ExtractorFunc func(ctx context.Context, p domain.Part, lim domain.MultimodalLimits) (domain.Extraction, error)

// Extractors is a fake ExtractorRunner.
type Extractors struct {
	Refs  []ports.ExtractorRef
	Funcs map[string]ExtractorFunc
}

func (e *Extractors) Extractors() []ports.ExtractorRef { return e.Refs }

func (e *Extractors) Extract(ctx context.Context, name string, p domain.Part, lim domain.MultimodalLimits) (domain.Extraction, error) {
	f, ok := e.Funcs[name]
	if !ok {
		return domain.Extraction{}, fmt.Errorf("no extractor %q", name)
	}
	return f(ctx, p, lim)
}

var _ ports.ExtractorRunner = (*Extractors)(nil)

// PackageNames is a fake PackageNameIndex: Names maps an ecosystem to the
// names it lists (keys as domain.PackageKey without the ecosystem prefix).
// Ecosystems absent from Names are not covered.
type PackageNames struct {
	Names map[string]map[string]bool
}

func (p *PackageNames) Lookup(ecosystem, name string) (bool, bool) {
	set, ok := p.Names[ecosystem]
	if !ok {
		return false, false
	}
	return set[strings.TrimPrefix(domain.PackageKey(ecosystem, name), ecosystem+"/")], true
}

var _ ports.PackageNameIndex = (*PackageNames)(nil)

// AuditStore is an in-memory ports.AuditStore. Tamper lets tests rewrite an
// entry behind the use case's back.
type AuditStore struct {
	mu      sync.Mutex
	entries []domain.AuditEntry
	cps     []domain.Envelope
}

func (s *AuditStore) Last(context.Context) (domain.AuditEntry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) == 0 {
		return domain.AuditEntry{}, false, nil
	}
	return s.entries[len(s.entries)-1], true, nil
}

func (s *AuditStore) Append(_ context.Context, e domain.AuditEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.Seq != uint64(len(s.entries))+1 {
		return fmt.Errorf("audit: entry %d is not the next (%d)", e.Seq, len(s.entries)+1)
	}
	s.entries = append(s.entries, e)
	return nil
}

func (s *AuditStore) Entries(context.Context) ([]domain.AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]domain.AuditEntry(nil), s.entries...), nil
}

func (s *AuditStore) AppendCheckpoint(_ context.Context, env domain.Envelope) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cps = append(s.cps, env)
	return nil
}

func (s *AuditStore) Checkpoints(context.Context) ([]domain.Envelope, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]domain.Envelope(nil), s.cps...), nil
}

// Tamper replaces entry i (0-based) with f(entry), simulating a rewrite.
func (s *AuditStore) Tamper(i int, f func(*domain.AuditEntry)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.entries[i])
}

var _ ports.AuditStore = (*AuditStore)(nil)

// Broker is a fake CredentialBroker. It mints "Bearer tok-<n>" credentials
// that expire after TTL (default 10 minutes) and counts calls.
type Broker struct {
	mu    sync.Mutex
	Calls int
	Err   error
	Clock ports.Clock
	TTL   time.Duration
	// Audience overrides the audience of minted credentials (to test binding).
	Audience string
}

func (b *Broker) Mint(_ context.Context, r ports.MintRequest) (ports.Credential, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.Calls++
	if b.Err != nil {
		return ports.Credential{}, b.Err
	}
	ttl := b.TTL
	if ttl == 0 {
		ttl = 10 * time.Minute
	}
	now := time.Now()
	if b.Clock != nil {
		now = b.Clock.Now()
	}
	aud := r.Audience
	if b.Audience != "" {
		aud = b.Audience
	}
	return ports.Credential{ID: fmt.Sprintf("cred-%d", b.Calls), Audience: aud, Header: "Authorization",
		Value: fmt.Sprintf("Bearer tok-%d", b.Calls), ExpiresAt: now.Add(ttl)}, nil
}

var _ ports.CredentialBroker = (*Broker)(nil)

// Auditor is a fake ports.Auditor that keeps records in memory.
type Auditor struct {
	mu      sync.Mutex
	Records []domain.AuditRecord
	Err     error
}

func (a *Auditor) Record(_ context.Context, r domain.AuditRecord) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.Err != nil {
		return a.Err
	}
	a.Records = append(a.Records, r)
	return nil
}

var _ ports.Auditor = (*Auditor)(nil)

// SkillSource is a fake ports.SkillSource: it lists Skills, and reads the
// text of a file from Files, keyed by the skill's Rel and "/" and the
// file's path.
//
// Place stands in for the disk: it expands "~" to Home, rewrites every
// spelling in Same to the one it maps to (a stand-in for Unicode NFC, which
// Fold applies too), follows Links element by element as the system does (a
// path to the folder that it is a link to, so that a ".." after a link climbs
// from where the link points; a target is taken as it is written) and says
// that a path exists when Exists holds it.
type SkillSource struct {
	List   []domain.SkillRef
	Files  map[string][]byte
	Err    error
	Home   string
	Same   map[string]string
	Links  map[string]string
	Exists map[string]bool
	mu     sync.Mutex
	Reads  []string
}

func (s *SkillSource) Skills(context.Context, string) ([]domain.SkillRef, error) {
	return s.List, s.Err
}

func (s *SkillSource) Read(_ context.Context, sk domain.SkillRef, f domain.SkillFile, _ int64) ([]byte, error) {
	key := sk.Rel + "/" + f.Path
	s.mu.Lock()
	s.Reads = append(s.Reads, key)
	s.mu.Unlock()
	b, ok := s.Files[key]
	if !ok {
		return nil, fmt.Errorf("no file %s", key)
	}
	return b, nil
}

// Raw gives the same bytes as Read.
func (s *SkillSource) Raw(ctx context.Context, sk domain.SkillRef, f domain.SkillFile, maxBytes int64) ([]byte, error) {
	return s.Read(ctx, sk, f, maxBytes)
}

func (s *SkillSource) Place(p string) (string, bool) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		p = s.Home + p[1:]
	}
	cur := ""
	if strings.HasPrefix(p, "/") {
		cur = "/"
	}
	for _, e := range strings.Split(s.Fold(p), "/") {
		switch e {
		case "", ".":
		case "..":
			cur = path.Dir(cur)
		default:
			cur = path.Join(cur, e)
			if t, ok := s.Links[cur]; ok {
				cur = path.Clean(t)
			}
		}
	}
	return cur, s.Exists[cur]
}

func (s *SkillSource) Fold(name string) string {
	for from, to := range s.Same {
		name = strings.ReplaceAll(name, from, to)
	}
	return name
}

// SkillJudge is a fake ports.SkillJudge: it answers every request with
// Result, or with ByRel[request.Rel] when set, and records the requests.
type SkillJudge struct {
	Result ports.JudgeResult
	ByRel  map[string]ports.JudgeResult
	mu     sync.Mutex
	Calls  []ports.JudgeRequest
	Cost   domain.JudgeLedger
}

func (j *SkillJudge) Judge(_ context.Context, r ports.JudgeRequest) (ports.JudgeResult, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.Calls = append(j.Calls, r)
	if res, ok := j.ByRel[r.Rel]; ok {
		return res, nil
	}
	return j.Result, nil
}

func (j *SkillJudge) Ledger() domain.JudgeLedger { return j.Cost }

func (j *SkillJudge) Overhead() int { return 2000 }

// SecretPatterns is a fake ports.SecretPatterns: every occurrence of one of
// Values in a text is a span.
type SecretPatterns struct {
	Values []string
}

func (s SecretPatterns) SecretSpans(text []byte) []domain.Span {
	var out []domain.Span
	for _, v := range s.Values {
		for at := 0; v != ""; {
			i := strings.Index(string(text[at:]), v)
			if i < 0 {
				break
			}
			out = append(out, domain.Span{Start: at + i, End: at + i + len(v)})
			at += i + len(v)
		}
	}
	return out
}

var _ ports.SecretPatterns = SecretPatterns{}

// IndicatorSource is a fake ports.IndicatorSource: it returns Feed or Err.
type IndicatorSource struct {
	Feed domain.IndicatorFeed
	Err  error
}

func (s *IndicatorSource) Fetch(context.Context) (domain.IndicatorFeed, error) { return s.Feed, s.Err }

// IndicatorStore is an in-memory ports.IndicatorStore.
type IndicatorStore struct {
	Cache domain.IndicatorCache
	Err   error
	Saves int
}

func (s *IndicatorStore) Load(context.Context) (domain.IndicatorCache, error) { return s.Cache, s.Err }

func (s *IndicatorStore) Save(_ context.Context, c domain.IndicatorCache) error {
	s.Cache = c
	s.Saves++
	return nil
}
