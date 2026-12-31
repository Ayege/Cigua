package console

import (
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Tabs of the inventory page and the values of its filters.
const (
	tabAssets     = "assets"
	tabRegister   = "register"
	tabPosture    = "posture"
	keyRegister   = "register"
	keyTier       = "tier"
	regComplete   = "complete"
	regIncomplete = "incomplete"
	regNone       = "not registered"
	kindMCPServer = "mcp_server"
	kindAgent     = "agent"
)

// AssetRow is one asset of the inventory list with what is wrong with it:
// its failing posture checks, its advisories and its register entry.
type AssetRow struct {
	Asset      v1alpha1.AIAsset
	Href       string
	Checks     int    // posture results that name the asset
	Fails      int    // the failing ones
	Severity   string // the worst problem; "" when none was found
	Malicious  bool
	Advisories []string
	Register   *RegisterRow
}

// Reason says what is wrong in words: "Malicious package, 2 failing checks".
func (r AssetRow) Reason() string {
	var parts []string
	if r.Malicious {
		parts = append(parts, "malicious package")
	}
	if n := len(r.Advisories); n > 0 {
		parts = append(parts, plural(n, "known vulnerability", "known vulnerabilities"))
	}
	if r.Fails > 0 {
		parts = append(parts, plural(r.Fails, "failing check", "failing checks"))
	}
	return upperFirst(strings.Join(parts, ", "))
}

// RegisterState is complete, incomplete or not registered.
func (r AssetRow) RegisterState() string {
	switch {
	case r.Register == nil:
		return regNone
	case len(r.Register.Missing) > 0 || r.Register.Expired:
		return regIncomplete
	}
	return regComplete
}

// assetHref is the page of one asset.
func assetHref(ns, name string) string {
	return "/inventory/asset?" + url.Values{"ns": {ns}, "name": {name}}.Encode()
}

// assetNamed is the index of the asset a posture result names, or -1. A
// resource is "name" or "Kind/name": the asset with that exact name wins
// over one whose name is only part of the resource.
func assetNamed(assets []v1alpha1.AIAsset, resource, ns string) int {
	part := -1
	for i, a := range assets {
		n := a.Spec.Name
		if n == "" || (ns != "" && a.Namespace != "" && ns != a.Namespace) {
			continue
		}
		if resource == n || strings.HasSuffix(resource, "/"+n) {
			return i
		}
		if part < 0 && strings.Contains(resource, n) {
			part = i
		}
	}
	return part
}

// assetOfResult is the index of the asset a posture result is about, or -1.
// A result that carries its asset's id belongs to that asset or to none;
// only one without an id is matched by name.
func assetOfResult(assets []v1alpha1.AIAsset, ids map[string]int, f ReportResult) int {
	if f.AssetID == "" {
		return assetNamed(assets, f.Resource, f.Namespace)
	}
	if i, ok := ids[f.AssetID]; ok {
		return i
	}
	return -1
}

// assetIndex is the index of each asset by its id, the first one winning.
func assetIndex(assets []v1alpha1.AIAsset) map[string]int {
	ids := make(map[string]int, len(assets))
	for i, a := range assets {
		id := assetOf(a).ID
		if _, dup := ids[id]; !dup {
			ids[id] = i
		}
	}
	return ids
}

// postureByAsset gives each asset the posture results that name it.
func postureByAsset(assets []v1alpha1.AIAsset, findings []ReportResult) [][]ReportResult {
	out := make([][]ReportResult, len(assets))
	ids := assetIndex(assets)
	for _, f := range findings {
		if i := assetOfResult(assets, ids, f); i >= 0 {
			out[i] = append(out[i], f)
		}
	}
	return out
}

// worse is the more severe of two severities.
func worse(a, b string) string {
	if sevRank[sevKey(b)] > sevRank[sevKey(a)] {
		return b
	}
	return a
}

// assetRow joins one asset with its posture results and advisories. p are
// its properties with the advisory matches (annotate).
func assetRow(a v1alpha1.AIAsset, p map[string]string, posture []ReportResult, now time.Time) AssetRow {
	r := AssetRow{Asset: a, Href: assetHref(a.Namespace, a.Spec.Name), Checks: len(posture)}
	for _, f := range posture {
		if f.Result == resultFail {
			r.Fails++
			r.Severity = worse(r.Severity, sevKey(f.Severity))
		}
	}
	if p[app.PropMalicious] == "true" {
		r.Malicious, r.Severity = true, sevCritical
	}
	if ids := p[app.PropAdvisories]; ids != "" {
		r.Advisories = strings.Split(ids, ",")
		sev := sevKey(p[app.PropAdvSeverity])
		if sev == "none" {
			sev = "high"
		}
		r.Severity = worse(r.Severity, sev)
	}
	if a.Spec.Register != nil {
		reg := registerRow(a, *a.Spec.Register, now)
		r.Register = &reg
	}
	return r
}

// assetRows is every asset as a row, in the snapshot's order.
func assetRows(snap Snapshot, advisories []domain.Advisory, now time.Time) []AssetRow {
	ann := annotate(snap.Assets, advisories)
	posture := postureByAsset(snap.Assets, snap.Findings)
	out := make([]AssetRow, 0, len(snap.Assets))
	for i, a := range snap.Assets {
		p := a.Spec.Properties
		if ann != nil {
			p = ann[i].Spec.Properties
		}
		out = append(out, assetRow(a, p, posture[i], now))
	}
	return out
}

// InventoryView is the inventory page: one tab each for the assets, the AI
// system register and the posture checks. A filter applies to the open tab.
type InventoryView struct {
	Tab          string
	Rows         []AssetRow // the assets tab, paged
	AssetPager   Pager
	Assets       []v1alpha1.AIAsset // every asset that matches, for the download
	Findings     []ReportResult
	FindingPager Pager
	Register     []RegisterRow
	Filters      FilterBar
	Query        url.Values
	// Counts over the whole inventory, whatever the filter.
	Total, Problems, FailTotal, Registered, Incomplete int
	assets                                             []v1alpha1.AIAsset
	assetIDs                                           map[string]int
}

// AssetOf links a posture result to the asset it names; nil when it names
// none Cigua inventoried.
func (v InventoryView) AssetOf(f ReportResult) *Link {
	i := assetOfResult(v.assets, v.assetIDs, f)
	if i < 0 {
		return nil
	}
	a := v.assets[i]
	return &Link{Label: a.Spec.Name, Href: assetHref(a.Namespace, a.Spec.Name)}
}

// inventoryTab is the tab a request opens. Without ?tab=, a posture filter
// or the download of another table picks its tab, so older links still work.
func inventoryTab(q url.Values) string {
	switch t := q.Get(keyTab); t {
	case tabAssets, tabRegister, tabPosture:
		return t
	}
	switch t := q.Get("table"); t {
	case tabRegister, tabPosture:
		return t
	}
	if q.Get(keyResult) != "" || q.Get(keySeverity) != "" {
		return tabPosture
	}
	return tabAssets
}

// BuildInventory builds the open tab: assets by ?kind= ?risk= ?register=
// ?source= ?q=, worst first; the register by ?tier= ?q=; posture results by
// ?result= ?severity= ?q=, failing and most severe first.
func BuildInventory(snap Snapshot, advisories []domain.Advisory, q url.Values, now time.Time) InventoryView {
	v := InventoryView{Query: q, Tab: inventoryTab(q), Total: len(snap.Assets), assets: snap.Assets, assetIDs: assetIndex(snap.Assets)}
	rows := assetRows(snap, advisories, now)
	for _, r := range rows {
		if r.Severity != "" {
			v.Problems++
		}
		if r.Register != nil {
			v.Registered++
			v.Register = append(v.Register, *r.Register)
			if r.RegisterState() == regIncomplete {
				v.Incomplete++
			}
		}
	}
	for _, f := range snap.Findings {
		if f.Result == resultFail {
			v.FailTotal++
		}
	}
	switch v.Tab {
	case tabRegister:
		v.Filters = v.filterRegister(q)
	case tabPosture:
		v.Filters = v.filterPosture(snap.Findings, q)
	default:
		v.Filters = v.filterAssets(rows, q)
	}
	v.Filters.Extra = []string{keyTab}
	tab := func(name, label string, n int) Link {
		return Link{Label: label, Href: "/inventory?tab=" + name, Current: v.Tab == name, Count: n}
	}
	v.Filters.Views = []Link{tab(tabAssets, "Assets", v.Total), tab(tabRegister, "Register", v.Registered),
		tab(tabPosture, "Posture checks", len(snap.Findings))}
	return v
}

func riskOf(r AssetRow) string {
	if r.Severity != "" {
		return riskWith
	}
	return riskNone
}

func (v *InventoryView) filterAssets(rows []AssetRow, q url.Values) FilterBar {
	var kinds, sources, risks, regs []string
	for _, r := range rows {
		kinds, sources = append(kinds, r.Asset.Spec.Kind), append(sources, r.Asset.Spec.Source)
		risks, regs = append(risks, riskOf(r)), append(regs, r.RegisterState())
	}
	fb := newFilterBar("/inventory", "assets", "name, location, namespace, owner", q,
		FilterSelect{Key: "kind", Label: "Kind", Options: options(q, "kind", kinds...), Counted: true},
		FilterSelect{Key: keyRisk, Label: "Problems", Options: options(q, keyRisk, risks...), Counted: true},
		FilterSelect{Key: keyRegister, Label: "Register", Options: options(q, keyRegister, regs...), Counted: true},
		FilterSelect{Key: keySource, Label: "Found by", Options: options(q, keySource, sources...), Counted: true})
	fb.Noun, fb.NounOne, fb.Total = "assets", "asset", len(rows)
	var out []AssetRow
	for _, r := range rows {
		a, owner := r.Asset, ""
		if r.Register != nil {
			owner = r.Register.Reg.Owner
		}
		if matchAny(q, "kind", []string{a.Spec.Kind}) && matchAny(q, keyRisk, []string{riskOf(r)}) &&
			matchAny(q, keyRegister, []string{r.RegisterState()}) && matchAny(q, keySource, []string{a.Spec.Source}) &&
			contains(q.Get("q"), a.Spec.Name, a.Spec.Location, a.Spec.Source, a.Namespace, owner) {
			out = append(out, r)
		}
	}
	// Worst first, then the most failing checks, then by name.
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := sevRank[sevKey(a.Severity)], sevRank[sevKey(b.Severity)]; (a.Severity != "") != (b.Severity != "") || ra != rb {
			if (a.Severity != "") != (b.Severity != "") {
				return a.Severity != ""
			}
			return ra > rb
		}
		if a.Fails != b.Fails {
			return a.Fails > b.Fails
		}
		return a.Asset.Spec.Name < b.Asset.Spec.Name
	})
	sortRows(out, q, map[string]func(a, b AssetRow) bool{
		"kind": func(a, b AssetRow) bool { return a.Asset.Spec.Kind < b.Asset.Spec.Kind },
		"name": func(a, b AssetRow) bool { return a.Asset.Spec.Name < b.Asset.Spec.Name },
	})
	for _, r := range out {
		v.Assets = append(v.Assets, r.Asset)
	}
	fb.Shown = len(out)
	v.Rows, v.AssetPager = paginate(out, q, PageSize)
	return fb
}

func (v *InventoryView) filterRegister(q url.Values) FilterBar {
	var tiers []string
	for _, r := range v.Register {
		tiers = append(tiers, r.Reg.RiskTier)
	}
	fb := newFilterBar("/inventory", "the register", "system, owner, purpose", q,
		FilterSelect{Key: keyTier, Label: "Risk tier", Options: options(q, keyTier, tiers...), Counted: true})
	fb.Noun, fb.NounOne, fb.Total = "systems", "system", len(v.Register)
	out := v.Register[:0:0]
	for _, r := range v.Register {
		if matchAny(q, keyTier, []string{r.Reg.RiskTier}) && contains(q.Get("q"), r.Asset.Spec.Name, r.Reg.Owner, r.Reg.Purpose, r.Asset.Namespace) {
			out = append(out, r)
		}
	}
	v.Register, fb.Shown = out, len(out)
	return fb
}

func (v *InventoryView) filterPosture(findings []ReportResult, q url.Values) FilterBar {
	fb := newFilterBar("/inventory", "posture checks", "rule, resource, message", q,
		FilterSelect{Key: keyResult, Label: "Result", Options: options(q, keyResult, resultFail, resultWarn, "error", "pass", "skip")},
		FilterSelect{Key: keySeverity, Label: "Severity", Options: options(q, keySeverity, severityKeys...)})
	fb.Noun, fb.NounOne, fb.Total = "results", keyResult, len(findings)
	var fs []ReportResult
	for _, f := range findings {
		if matchAny(q, keyResult, []string{f.Result}) && matchAny(q, keySeverity, []string{f.Severity}) &&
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
	fb.Shown = len(fs)
	v.Findings, v.FindingPager = paginate(fs, q, PageSize)
	return fb
}

// AssetFact is one line of an asset's description: a property in words.
type AssetFact struct {
	Label, Value string
	Code         bool   // a command, path or id: shown in monospace
	Tone         string // "bad" or "warn" when the value is a problem; else ""
	Note         string // why it is a problem
}

// assetProps are the properties the asset page explains, in the order shown.
// The rest stay under "All properties".
var assetProps = []struct {
	key, label string
	code       bool
}{
	{"transport", "Transport", false}, {"command", "Command", true}, {"url", "URL", true},
	{"package", "Package", true}, {"version", "Version", true}, {"ecosystem", "Ecosystem", false},
	{"config", "Defined in", true}, {"secrets_in_config", "Secrets in its config", false},
	{"format", "Format", false}, {"signed", "Signed", false}, {keyTrust, "Trust", false},
	{"exposure", "Exposure", false}, {"engine", "Engine", false},
}

// assetFacts describes an asset from its properties.
func assetFacts(p map[string]string) []AssetFact {
	var out []AssetFact
	for _, d := range assetProps {
		val := p[d.key]
		if val == "" {
			continue
		}
		f := AssetFact{Label: d.label, Value: val, Code: d.code}
		switch val {
		case "true":
			f.Value = "Yes"
		case "false":
			f.Value = "No"
		}
		switch {
		case d.key == "secrets_in_config" && val == "true":
			f.Tone, f.Note = "bad", "a secret is written in plain text"
		case d.key == "signed" && val == "false":
			f.Tone, f.Note = "warn", "no verified signature"
		case d.key == keyTrust && val != "trusted":
			f.Tone, f.Note = "warn", "not evaluated as trusted"
		case d.key == "url" && strings.HasPrefix(val, "http://"):
			f.Tone, f.Note = "warn", "plain HTTP, not encrypted"
		}
		out = append(out, f)
	}
	return out
}

// PolicyUse is an agent policy that refers to an asset, and how.
type PolicyUse struct {
	Name, How string
}

// policiesFor lists the agent policies that govern an agent, or whose rules
// name an MCP server.
func policiesFor(a v1alpha1.AIAsset, policies []*v1alpha1.AgentPolicy) []PolicyUse {
	var out []PolicyUse
	for _, p := range policies {
		switch a.Spec.Kind {
		case kindAgent:
			if governs(p, a.Spec.Location) || governs(p, a.Spec.Name) {
				out = append(out, PolicyUse{Name: p.Name, How: "governs this agent"})
			}
		case kindMCPServer:
			count := func(rs []v1alpha1.ToolRule) (n int) {
				for _, r := range rs {
					if r.Server == a.Spec.Name {
						n++
					}
				}
				return n
			}
			allow, hold, deny := count(p.Spec.Allow), count(p.Spec.RequireApproval), count(p.Spec.Deny)
			if allow+hold+deny > 0 {
				out = append(out, PolicyUse{Name: p.Name, How: plural(allow, "tool allowed", "tools allowed") + ", " +
					plural(hold, "needs approval", "need approval") + ", " + plural(deny, "denied", "denied")})
			}
		}
	}
	return out
}

// configOf is the file an asset is defined in: its config property, or the
// part of its location before "#".
func configOf(a v1alpha1.AIAsset) string {
	if c := a.Spec.Properties["config"]; c != "" {
		return c
	}
	if file, _, ok := strings.Cut(a.Spec.Location, "#"); ok {
		return file
	}
	return ""
}

// maxSiblings is how many assets of the same file the asset page names.
const maxSiblings = 8

// AssetDetail is one AIAsset with everything that refers to it.
type AssetDetail struct {
	Row       AssetRow
	Asset     v1alpha1.AIAsset
	Register  *RegisterRow
	Failing   []ReportResult // its failing posture checks, most severe first
	Other     []ReportResult // its other posture results
	Facts     []AssetFact
	Policies  []PolicyUse
	Config    string            // the file it is defined in, when others are too
	Siblings  []AssetRow        // other assets of that file, worst first
	MoreSibs  int               // siblings not listed
	IntelOK   bool              // threat intel was read, so no advisory means none is known
	Annotated map[string]string // properties including advisory matches
	Graph     AssetGraph        // what the entity graph knows of the asset
}

// Heading is the page title: the asset's name.
func (d AssetDetail) Heading() string { return d.Asset.Spec.Name }

// Governable reports whether agent policies apply to this kind of asset.
func (d AssetDetail) Governable() bool {
	return d.Asset.Spec.Kind == kindAgent || d.Asset.Spec.Kind == kindMCPServer
}

// BuildAssetDetail finds the asset by namespace and name.
func BuildAssetDetail(snap Snapshot, in Intel, ns, name string, now time.Time) (AssetDetail, bool) {
	ann := annotate(snap.Assets, in.Advisories)
	posture := postureByAsset(snap.Assets, snap.Findings)
	for i, a := range snap.Assets {
		if a.Spec.Name != name || a.Namespace != ns {
			continue
		}
		d := AssetDetail{Asset: a, Annotated: a.Spec.Properties}
		if ann != nil {
			d.Annotated = ann[i].Spec.Properties
		}
		d.Row = assetRow(a, d.Annotated, posture[i], now)
		d.Register = d.Row.Register
		for _, f := range posture[i] {
			if f.Result == resultFail {
				d.Failing = append(d.Failing, f)
			} else {
				d.Other = append(d.Other, f)
			}
		}
		sort.SliceStable(d.Failing, func(x, y int) bool {
			return sevRank[sevKey(d.Failing[x].Severity)] > sevRank[sevKey(d.Failing[y].Severity)]
		})
		d.Facts = assetFacts(d.Annotated)
		d.Policies = policiesFor(a, snap.AgentPolicies)
		if cfg := configOf(a); cfg != "" {
			for j, b := range snap.Assets {
				if j != i && configOf(b) == cfg {
					d.Siblings = append(d.Siblings, assetRow(b, b.Spec.Properties, posture[j], now))
				}
			}
			if len(d.Siblings) > 0 {
				d.Config = cfg
			}
			sort.SliceStable(d.Siblings, func(x, y int) bool {
				return sevRank[sevKey(d.Siblings[x].Severity)] > sevRank[sevKey(d.Siblings[y].Severity)]
			})
			if len(d.Siblings) > maxSiblings {
				d.MoreSibs, d.Siblings = len(d.Siblings)-maxSiblings, d.Siblings[:maxSiblings]
			}
		}
		return d, true
	}
	return AssetDetail{}, false
}
