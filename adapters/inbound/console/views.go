package console

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// TargetF1 and TargetFPR are the prompt-injection target, which
// /api/v1/coverage reports as "targets" for compatibility. Ids are rated
// against the target of their own category (qualityTargets).
const (
	TargetF1  = 0.90
	TargetFPR = 0.01
)

// qualityTargets are the per-category quality targets (catalog/targets.yaml),
// the ones Bench and `cigua coverage` rate against (ADR-0017, ADR-0018). A
// detection id "meets target" only with a Bench scorecard that reaches the
// target of its category.
var qualityTargets = catalog.Targets()

// targetCatalog gives the category of a score rated without its catalog
// entry (meets).
var targetCatalog = catalog.Default()

// Coverage statuses (ADR-0018).
const (
	StatusMeets         = "meets target"
	StatusBelow         = "below target"
	StatusUnmeasured    = "not measured"
	StatusDeterministic = "deterministic"
)

// CoverageRow is one catalog id.
type CoverageRow struct {
	ID       string  `json:"id"`
	Title    string  `json:"title"`
	Category string  `json:"category"`
	Severity string  `json:"severity"`
	Status   string  `json:"status"`
	Detector string  `json:"detector,omitempty"`
	Suite    string  `json:"suite,omitempty"`
	F1       float64 `json:"f1"`
	Recall   float64 `json:"recall"`
	FPR      float64 `json:"fpr"`
	// Directions the id inspects (catalog); empty means every direction.
	Directions []string `json:"directions,omitempty"`
	// Target is the quality target of the id's category, the one Status
	// is rated against.
	Target CoverageTarget `json:"target"`
}

// CoverageTarget is a category's quality target, with the keys of
// catalog/targets.yaml.
type CoverageTarget struct {
	MinF1     float64 `json:"min_f1"`
	MinRecall float64 `json:"min_recall"`
	MaxFPR    float64 `json:"max_fpr"`
}

// Coverage is the per-id coverage view. It is a preview of ADR-0018: it
// reports what Bench has measured, and says so; it does not yet know which
// detectors a given route runs.
type Coverage struct {
	Rows   []CoverageRow  `json:"rows"`
	Counts map[string]int `json:"counts"`
}

// resultFail is the PolicyReport result for a failed check.
const resultFail = "fail"

// meets reports whether a score reaches the target of its id's category.
func meets(d domain.DetectionScore) bool {
	var c domain.Category // unknown ids get the default target
	if e, ok := targetCatalog.Lookup(d.ID); ok {
		c = e.Category
	}
	return qualityTargets.For(c).Met(d)
}

// pct formats a ratio as a percentage with at most one decimal: 0.955 is
// "95.5%", 0.9 is "90%".
func pct(f float64) string {
	return strings.TrimRight(strings.TrimRight(formatFloat(f*100, 1), "0"), ".") + "%"
}

// targetText says a quality target in words: "F1 ≥ 90%, false-positive
// rate ≤ 1%".
func targetText(t domain.QualityTarget) string {
	var parts []string
	if t.MinF1 > 0 {
		parts = append(parts, "F1 ≥ "+pct(t.MinF1))
	}
	if t.MinRecall > 0 {
		parts = append(parts, "recall ≥ "+pct(t.MinRecall))
	}
	if t.MaxFPR > 0 {
		parts = append(parts, "false-positive rate ≤ "+pct(t.MaxFPR))
	} else {
		parts = append(parts, "no false positives")
	}
	return strings.Join(parts, ", ")
}

// misses names each metric of s that misses t, with its value and the
// target: "recall 90% (target ≥ 95%)".
func misses(t domain.QualityTarget, s domain.DetectionScore) []string {
	var out []string
	if s.F1 < t.MinF1 {
		out = append(out, "F1 "+pct(s.F1)+" (target ≥ "+pct(t.MinF1)+")")
	}
	if s.Recall < t.MinRecall {
		out = append(out, "recall "+pct(s.Recall)+" (target ≥ "+pct(t.MinRecall)+")")
	}
	if s.FPR > t.MaxFPR {
		out = append(out, "false-positive rate "+pct(s.FPR)+" (target ≤ "+pct(t.MaxFPR)+")")
	}
	return out
}

// BuildCoverage rates every catalog id from the best scorecard that scores it.
func BuildCoverage(cat *domain.Catalog, snap Snapshot) Coverage {
	cov := Coverage{Counts: map[string]int{StatusMeets: 0, StatusBelow: 0, StatusUnmeasured: 0, StatusDeterministic: 0}}
	if cat == nil {
		return cov
	}
	for _, e := range cat.All() {
		t := qualityTargets.For(e.Category)
		row := CoverageRow{ID: string(e.ID), Title: e.Title, Category: string(e.Category), Severity: e.DefaultSeverity.String(), Status: StatusUnmeasured,
			Target: CoverageTarget{MinF1: t.MinF1, MinRecall: t.MinRecall, MaxFPR: t.MaxFPR}}
		for _, d := range e.Directions {
			row.Directions = append(row.Directions, string(d))
		}
		var best *domain.DetectionScore
		for _, sc := range snap.Scorecards {
			if d, ok := sc.Score(e.ID); ok && (d.TP+d.FN) > 0 && (best == nil || d.F1 > best.F1) {
				d := d
				best = &d
				row.Detector, row.Suite = sc.Detector+"@"+sc.Version, sc.Suite
			}
		}
		if best != nil {
			row.F1, row.Recall, row.FPR = best.F1, best.Recall, best.FPR
			row.Status = StatusBelow
			if t.Met(*best) {
				row.Status = StatusMeets
			}
		}
		// Tool-call authorization is a rule, not a guess, once agents have a policy.
		if e.ID == "CG-AG-002" && len(snap.AgentPolicies) > 0 {
			row.Status, row.Detector, row.Suite = StatusDeterministic, "AgentPolicy", ""
		}
		cov.Counts[row.Status]++
		cov.Rows = append(cov.Rows, row)
	}
	order := map[string]int{StatusBelow: 0, StatusUnmeasured: 1, StatusMeets: 2, StatusDeterministic: 3}
	sev := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	sort.SliceStable(cov.Rows, func(i, j int) bool {
		a, b := cov.Rows[i], cov.Rows[j]
		if order[a.Status] != order[b.Status] {
			return order[a.Status] < order[b.Status]
		}
		return sev[a.Severity] < sev[b.Severity]
	})
	return cov
}

// Gaps are the ids below target or not measured, most severe first.
func (c Coverage) Gaps() []CoverageRow {
	var out []CoverageRow
	for _, r := range c.Rows {
		if r.Status == StatusBelow || r.Status == StatusUnmeasured {
			out = append(out, r)
		}
	}
	return out
}

// CoverageList is the detectors page: filtered, sorted and paged.
type CoverageList struct {
	Coverage
	Shown                        []CoverageRow
	Pager                        Pager
	Status, Category, Severities []Option
	Query                        url.Values
}

var sevRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

// BuildCoverageList filters the coverage rows by ?status= ?category=
// ?severity= ?q= and sorts by ?sort=.
func BuildCoverageList(cat *domain.Catalog, snap Snapshot, q url.Values) CoverageList {
	l := CoverageList{Coverage: BuildCoverage(cat, snap), Query: q}
	var cats []string
	for _, r := range l.Rows {
		cats = append(cats, r.Category)
	}
	l.Status = options(q, "status", StatusBelow, StatusUnmeasured, StatusMeets, StatusDeterministic)
	l.Category = options(q, "category", cats...)
	l.Severities = options(q, "severity", "critical", "high", "medium", "low", "info")
	var rows []CoverageRow
	for _, r := range l.Rows {
		if match(q, "status", r.Status) && match(q, "category", r.Category) && match(q, "severity", r.Severity) &&
			contains(q.Get("q"), r.ID, r.Title, r.Detector, r.Suite) {
			rows = append(rows, r)
		}
	}
	sortRows(rows, q, map[string]func(a, b CoverageRow) bool{
		"id":       func(a, b CoverageRow) bool { return a.ID < b.ID },
		"severity": func(a, b CoverageRow) bool { return sevRank[a.Severity] > sevRank[b.Severity] },
		"status":   func(a, b CoverageRow) bool { return a.Status < b.Status },
		"f1":       func(a, b CoverageRow) bool { return a.F1 < b.F1 },
		"fpr":      func(a, b CoverageRow) bool { return a.FPR < b.FPR },
	})
	l.Shown, l.Pager = paginate(rows, q, PageSize)
	return l
}

// DetectorDetail is one catalog id: its mappings, every scorecard that
// measures it, the controls it serves and the profiles that enable it.
type DetectorDetail struct {
	Entry    domain.CatalogEntry
	Row      CoverageRow
	Target   string   // the category's quality target in words
	Why      []string // why the id has its status, in sentences (explainCoverage)
	Scores   []ScoreRow
	Shadows  []ShadowRow // shadow plugins that report the id
	Controls []domain.Control
	Profiles []ProfileRule
}

// ScoreRow is one scorecard's measurement of an id.
type ScoreRow struct {
	Detector, Suite string
	Score           domain.DetectionScore
	Meets           bool
	Misses          []string // each metric below target, with value and target
	NoPositives     bool     // the suite has no attack sample for the id
	Internal        bool     // a suite Cigua wrote itself (internalSuites)
}

// ProfileRule is a profile's rule for an id.
type ProfileRule struct {
	Profile, Action, Threshold string
	Enabled                    bool
}

// BuildDetectorDetail returns the detail of id, or false when the catalog
// does not know it.
// Heading is the page title: the detection id.
func (d DetectorDetail) Heading() string { return string(d.Entry.ID) }

func BuildDetectorDetail(cat *domain.Catalog, controls []domain.Control, snap Snapshot, id string) (DetectorDetail, bool) {
	if cat == nil {
		return DetectorDetail{}, false
	}
	e, ok := cat.Lookup(domain.DetectionID(id))
	if !ok {
		return DetectorDetail{}, false
	}
	t := qualityTargets.For(e.Category)
	d := DetectorDetail{Entry: e, Target: targetText(t)}
	for _, r := range BuildCoverage(cat, snap).Rows {
		if r.ID == id {
			d.Row = r
		}
	}
	for _, sc := range snap.Scorecards {
		if s, ok := sc.Score(e.ID); ok {
			row := ScoreRow{Detector: sc.Detector + "@" + sc.Version, Suite: sc.Suite, Score: s,
				NoPositives: s.TP+s.FN == 0, Internal: qualityTargets.Internal[sc.Suite]}
			row.Meets = !row.NoPositives && t.Met(s)
			if !row.NoPositives {
				row.Misses = misses(t, s)
			}
			d.Scores = append(d.Scores, row)
		}
	}
	sort.SliceStable(d.Scores, func(i, j int) bool { return d.Scores[i].Score.F1 > d.Scores[j].Score.F1 })
	d.Why = explainCoverage(d, t, snap)
	for _, c := range controls {
		for _, x := range c.Detections {
			if x == e.ID {
				d.Controls = append(d.Controls, c)
				break
			}
		}
	}
	for _, p := range snap.Profiles {
		for _, r := range p.Spec.Detections {
			if r.ID == id {
				d.Profiles = append(d.Profiles, ProfileRule{Profile: p.Name, Action: r.Action, Threshold: r.Threshold, Enabled: r.Enabled == nil || *r.Enabled})
			}
		}
	}
	return d, true
}

// Overview is the landing page.
type Overview struct {
	Coverage     Coverage
	Failing      []ReportResult // first failing posture results
	FailingTotal int
	LatestRisk   *int
	LatestPassed *bool
	BlockRate    float64 // share of verdicts that blocked (with metrics)
	Total        float64
	Hourly       []Bar
	Pending      int // -1: approvals not configured or unreachable
	Quarantined  int // -1: unknown
	Firing       int // alert rules firing; -1: unknown
	Unpolicied   int // inventoried agents without an AgentPolicy
	Attention    []Attention
	Setup        []Source // sources still to connect (setup checklist)
	Connected    int
	SetupTotal   int
}

// Bar is one bar of a no-JavaScript chart: Level is a height step 0..10
// (CSS classes, since the CSP forbids inline styles).
type Bar struct {
	Label          string
	Total, Blocked float64
	Level, Block   int
}

// BuildOverview summarizes the snapshot.
func BuildOverview(cat *domain.Catalog, snap Snapshot) Overview {
	o := Overview{Coverage: BuildCoverage(cat, snap), Pending: -1, Quarantined: -1, Firing: -1}
	for _, f := range snap.Findings {
		if f.Result == resultFail {
			o.FailingTotal++
			if len(o.Failing) < 6 {
				o.Failing = append(o.Failing, f)
			}
		}
	}
	var last time.Time
	for _, c := range snap.Campaigns {
		if c.Status.LastRun != nil && c.Status.LastRun.After(last) {
			last = c.Status.LastRun.Time
			o.LatestRisk, o.LatestPassed = c.Status.RiskScore, c.Status.Passed
		}
	}
	if m := snap.Metrics; m != nil {
		for _, v := range m.Verdicts {
			o.Total += v
		}
		if o.Total > 0 {
			o.BlockRate = m.Verdicts["block"] / o.Total
		}
		o.Hourly = bars(m.Hourly)
	}
	return o
}

func bars(bs []Bucket) []Bar {
	peak := 0.0
	for _, b := range bs {
		peak = max(peak, b.Total)
	}
	out := make([]Bar, 0, len(bs))
	for _, b := range bs {
		bar := Bar{Label: b.Start.UTC().Format("15:04"), Total: b.Total, Blocked: b.Blocked}
		if peak > 0 {
			bar.Level = level(b.Total / peak)
			bar.Block = level(b.Blocked / peak)
		}
		out = append(out, bar)
	}
	return out
}

// level maps 0..1 to 0..10, with any non-zero value at least 1.
func level(f float64) int {
	if f <= 0 {
		return 0
	}
	return max(1, min(10, int(f*10+0.5)))
}

// ApprovalsView splits approvals into pending and recently decided.
type ApprovalsView struct {
	Pending, Decided []domain.Approval
	Privileged       map[string]bool // pending ids whose tool is classed privileged: approving asks to confirm
	Configured       bool
	Error            string
	Filters          FilterBar
}

// BuildApprovals sorts pending approvals oldest first (the most urgent) and
// keeps the 25 newest decisions.
func BuildApprovals(as []domain.Approval) ApprovalsView {
	v := ApprovalsView{Configured: true}
	for _, a := range as {
		if a.Status == domain.ApprovalPending || a.Status == "" {
			v.Pending = append(v.Pending, a)
		} else {
			v.Decided = append(v.Decided, a)
		}
	}
	sort.SliceStable(v.Pending, func(i, j int) bool { return v.Pending[i].ExpiresAt.Before(v.Pending[j].ExpiresAt) })
	at := func(a domain.Approval) time.Time {
		if !a.Decided.IsZero() {
			return a.Decided
		}
		return a.Created
	}
	sort.SliceStable(v.Decided, func(i, j int) bool { return at(v.Decided[i]).After(at(v.Decided[j])) })
	if len(v.Decided) > 25 {
		v.Decided = v.Decided[:25]
	}
	return v
}

// AgentsView is the agents page.
type AgentsView struct {
	Policies   []*v1alpha1.AgentPolicy
	Profiles   []*v1alpha1.SecurityProfile
	Unpolicied []v1alpha1.AIAsset // agent assets no AgentPolicy covers (CG-POS-010)
	// Risks are each policy's settings that weaken it (app.ReviewAgentPolicy,
	// CG-POS-028), most severe first, by namespace/name.
	Risks   map[string][]app.ProtectionRisk
	Filters FilterBar
}

// RisksOf returns the risks of policy p.
func (v AgentsView) RisksOf(p *v1alpha1.AgentPolicy) []app.ProtectionRisk {
	return v.Risks[p.Namespace+"/"+p.Name]
}

// Severe counts the policies with a high or critical risk (the overview's
// attention list).
func (v AgentsView) Severe() int {
	n := 0
	for _, rs := range v.Risks {
		if app.MostSevere(rs) >= domain.SeverityHigh {
			n++
		}
	}
	return n
}

// governs reports whether policy p names agent id, as the guard matches it
// (domain.AgentMatchesAny: an invalid SPIFFE id is governed by nothing).
func governs(p *v1alpha1.AgentPolicy, id string) bool {
	return domain.AgentMatchesAny(p.Spec.Agents, id)
}

// BuildAgents lists policies and the inventoried agents without one.
func BuildAgents(snap Snapshot) AgentsView {
	v := AgentsView{Policies: snap.AgentPolicies, Profiles: snap.Profiles, Risks: map[string][]app.ProtectionRisk{}}
	for _, p := range snap.AgentPolicies {
		v.Risks[p.Namespace+"/"+p.Name] = reviewAgent(p)
	}
	for _, a := range snap.Assets {
		if a.Spec.Kind != "agent" {
			continue
		}
		covered := false
		for _, p := range snap.AgentPolicies {
			if governs(p, a.Spec.Name) || governs(p, a.Spec.Location) {
				covered = true
			}
		}
		if !covered {
			v.Unpolicied = append(v.Unpolicied, a)
		}
	}
	return v
}

// AgentDetail is one AgentPolicy with the runtime state of its agents.
type AgentDetail struct {
	Policy      *v1alpha1.AgentPolicy
	Profile     *v1alpha1.SecurityProfile // the SecurityProfile spec.profile names (the guard does not read it)
	Quarantines []domain.Quarantine
	Grants      []Grant
	Concrete    []string // agent ids without globs: timeline links
	StateErrors []string
	// Risks are the policy's settings that weaken it (app.ReviewAgentPolicy,
	// CG-POS-028), most severe first.
	Risks []app.ProtectionRisk
	// Coverage rates the ids that inspect tool calls and results under the
	// profile the guard runs when a route names none (B250): the guard picks
	// a profile per route, not per agent.
	Coverage ProfileRating
	// CoverageProfile names that profile; BuiltinProfile is true when no
	// SecurityProfile named default is loaded.
	CoverageProfile string
	BuiltinProfile  bool
	// ToolRoutes are the routes that carry tool calls and name another
	// profile: an agent's calls through them run that profile instead.
	ToolRoutes []*v1alpha1.GatewayPolicy
}

// Urgent is true when a risk is medium or worse.
func (d AgentDetail) Urgent() bool { return urgent(d.Risks) }

// AgentProtection is what an AgentPolicy turns on beyond its rules, with
// the defaults the guard applies to unset fields (Protection card).
type AgentProtection struct {
	FlowMode, FlowMatch string // approve|strict|monitor, taint|explained
	Egress              []string
	TrustedValues       int
	SessionSource       string // verified|client
	SessionKeys         int
	Containment         string // "" (none), "detect only" or "enforced"
	ToolClasses         []v1alpha1.ToolClass
}

// Protection reads the policy's protection settings.
func (d AgentDetail) Protection() AgentProtection {
	s := d.Policy.Spec
	pr := AgentProtection{FlowMode: domain.FlowApprove, FlowMatch: domain.FlowMatchTaint, SessionSource: domain.SessionSourceVerified,
		SessionKeys: len(s.SessionKeys), ToolClasses: s.ToolClasses}
	if f := s.Flow; f != nil {
		pr.Egress, pr.TrustedValues = f.EgressDestinations, len(f.TrustedValues)
		if f.Mode != "" {
			pr.FlowMode = f.Mode
		}
		if f.Match != "" {
			pr.FlowMatch = f.Match
		}
	}
	if s.SessionSource != "" {
		pr.SessionSource = s.SessionSource
	}
	if c := s.Containment; c != nil {
		pr.Containment = "detect only"
		if c.Enforce {
			pr.Containment = "enforced"
		}
	}
	return pr
}

// BuildAgentDetail returns the policy named name with the quarantines and
// grants of the agents it governs.
// Heading is the page title: the policy name.
func (d AgentDetail) Heading() string {
	if d.Policy == nil {
		return ""
	}
	return d.Policy.Name
}

func BuildAgentDetail(cat *domain.Catalog, snap Snapshot, name string, qs []domain.Quarantine, gs []Grant) (AgentDetail, bool) {
	var d AgentDetail
	for _, p := range snap.AgentPolicies {
		if p.Name == name {
			d.Policy = p
		}
	}
	if d.Policy == nil {
		return d, false
	}
	for _, p := range snap.Profiles {
		if p.Name == d.Policy.Spec.Profile {
			d.Profile = p
		}
	}
	d.Risks = reviewAgent(d.Policy)
	def := findProfile(snap, "")
	d.CoverageProfile, d.BuiltinProfile = "default", def == nil
	d.Coverage = rateProfile(BuildCoverage(cat, snap), snap, def, []string{string(domain.ProtocolMCP)})
	for _, gp := range snap.Routes {
		if p := gp.Spec.Profile; p != "" && p != "default" && protocolDirections(gp.Spec.Protocols)[string(domain.DirectionToolCall)] {
			d.ToolRoutes = append(d.ToolRoutes, gp)
		}
	}
	for _, q := range qs {
		if governs(d.Policy, q.Agent) {
			d.Quarantines = append(d.Quarantines, q)
		}
	}
	for _, g := range gs {
		if governs(d.Policy, g.Agent) {
			d.Grants = append(d.Grants, g)
		}
	}
	for _, a := range d.Policy.Spec.Agents {
		if !strings.ContainsAny(a, "*?[") {
			d.Concrete = append(d.Concrete, a)
		}
	}
	return d, true
}

// RegisterRow is one AI system register entry with what is missing.
type RegisterRow struct {
	Asset   v1alpha1.AIAsset
	Reg     v1alpha1.AIRegister
	Missing []string
	Expired bool
	Expires string
}

// InventoryView is the inventory and posture page.
type InventoryView struct {
	Assets                     []v1alpha1.AIAsset
	AssetPager                 Pager
	Findings                   []ReportResult
	FindingPager               Pager
	Register                   []RegisterRow
	Kinds, Results, Severities []Option
	Query                      url.Values
	FailTotal                  int
}

// BuildInventory filters assets by ?kind= ?q= and posture results by
// ?result= ?severity= ?q=; each list pages on its own (?page=, ?fpage=).
func BuildInventory(snap Snapshot, q url.Values, now time.Time) InventoryView {
	v := InventoryView{Query: q}
	var kinds []string
	var assets []v1alpha1.AIAsset
	for _, a := range snap.Assets {
		kinds = append(kinds, a.Spec.Kind)
		if match(q, "kind", a.Spec.Kind) && contains(q.Get("q"), a.Spec.Name, a.Spec.Location, a.Spec.Source, a.Namespace) {
			assets = append(assets, a)
		}
		if r := a.Spec.Register; r != nil {
			v.Register = append(v.Register, registerRow(a, *r, now))
		}
	}
	sortRows(assets, q, map[string]func(a, b v1alpha1.AIAsset) bool{
		"kind": func(a, b v1alpha1.AIAsset) bool { return a.Spec.Kind < b.Spec.Kind },
		"name": func(a, b v1alpha1.AIAsset) bool { return a.Spec.Name < b.Spec.Name },
	})
	v.Assets, v.AssetPager = paginate(assets, q, PageSize)
	var fs []ReportResult
	for _, f := range snap.Findings {
		if f.Result == resultFail {
			v.FailTotal++
		}
		if match(q, "result", f.Result) && match(q, "severity", f.Severity) &&
			contains(q.Get("q"), f.Policy, f.Rule, f.Resource, f.Message, f.Namespace) {
			fs = append(fs, f)
		}
	}
	sort.SliceStable(fs, func(i, j int) bool {
		if (fs[i].Result == resultFail) != (fs[j].Result == resultFail) {
			return fs[i].Result == resultFail
		}
		return sevRank[fs[i].Severity] > sevRank[fs[j].Severity]
	})
	fq := url.Values{}
	for k, vs := range q {
		fq[k] = vs
	}
	fq.Set("page", q.Get("fpage"))
	v.Findings, v.FindingPager = paginate(fs, fq, PageSize)
	// The finding pager's links must move ?fpage=, not ?page=.
	v.FindingPager.Prev, v.FindingPager.Next = "", ""
	if v.FindingPager.Page > 1 {
		v.FindingPager.Prev = qset(q, "fpage", strconv.Itoa(v.FindingPager.Page-1))
	}
	if v.FindingPager.Page < v.FindingPager.Pages {
		v.FindingPager.Next = qset(q, "fpage", strconv.Itoa(v.FindingPager.Page+1))
	}
	v.Kinds = options(q, "kind", kinds...)
	v.Results = options(q, "result", resultFail, "warn", "error", "pass", "skip")
	v.Severities = options(q, "severity", "critical", "high", "medium", "low", "info")
	return v
}

func registerRow(a v1alpha1.AIAsset, r v1alpha1.AIRegister, now time.Time) RegisterRow {
	row := RegisterRow{Asset: a, Reg: r}
	for _, f := range []struct{ name, v string }{{"owner", r.Owner}, {"purpose", r.Purpose}, {"risk tier", r.RiskTier}} {
		if f.v == "" {
			row.Missing = append(row.Missing, f.name)
		}
	}
	if len(r.DataCategories) == 0 {
		row.Missing = append(row.Missing, "data categories")
	}
	if r.Approval == nil || r.Approval.ApprovedBy == "" {
		row.Missing = append(row.Missing, "approval")
	} else if r.Approval.Expires != "" {
		row.Expires = r.Approval.Expires
		if t, err := parseDate(r.Approval.Expires); err == nil && t.Before(now) {
			row.Expired = true
		}
	}
	return row
}

func parseDate(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02", s)
}

// CampaignDetail is one red-team campaign.
type CampaignDetail struct {
	Campaign    *v1alpha1.RedTeamCampaign
	SuccessRate float64 // succeeded / attempted
	Delta       *int    // risk minus baseline
}

// BuildCampaigns sorts campaigns by risk, highest first; unscored last.
func BuildCampaigns(snap Snapshot) []CampaignDetail {
	out := make([]CampaignDetail, 0, len(snap.Campaigns))
	for _, c := range snap.Campaigns {
		out = append(out, campaignDetail(c))
	}
	risk := func(c CampaignDetail) int {
		if c.Campaign.Status.RiskScore == nil {
			return -1
		}
		return *c.Campaign.Status.RiskScore
	}
	sort.SliceStable(out, func(i, j int) bool { return risk(out[i]) > risk(out[j]) })
	return out
}

func campaignDetail(c *v1alpha1.RedTeamCampaign) CampaignDetail {
	d := CampaignDetail{Campaign: c}
	if c.Status.Attempted > 0 {
		d.SuccessRate = float64(c.Status.Succeeded) / float64(c.Status.Attempted)
	}
	if c.Status.RiskScore != nil && c.Spec.Baseline != nil {
		x := *c.Status.RiskScore - *c.Spec.Baseline
		d.Delta = &x
	}
	return d
}

// BuildCampaignDetail returns the campaign named name.
// Heading is the page title: the campaign name.
func (d CampaignDetail) Heading() string {
	if d.Campaign == nil {
		return ""
	}
	return d.Campaign.Name
}

func BuildCampaignDetail(snap Snapshot, name string) (CampaignDetail, bool) {
	for _, c := range snap.Campaigns {
		if c.Name == name {
			return campaignDetail(c), true
		}
	}
	return CampaignDetail{}, false
}

// formatFloat formats f with prec decimals.
func formatFloat(f float64, prec int) string { return strconv.FormatFloat(f, 'f', prec, 64) }

// until renders a time in the future ("in 56m"), or "expired".
func until(d time.Duration) string {
	switch {
	case d <= 0:
		return "expired"
	case d < time.Minute:
		return "in under a minute"
	case d < time.Hour:
		return fmt.Sprintf("in %dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("in %dh", int(d.Hours()))
	}
	return fmt.Sprintf("in %dd", int(d.Hours()/24))
}

func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}
