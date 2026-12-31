package console

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// The console's shared presentation (ADR-0052): one severity component, one
// status component, the navigation and its counts, and the filter state that
// every list page keeps in its URL.

// Severity keys.
const (
	sevCritical = "critical"
	sevHigh     = "high"
	sevMedium   = "medium"
	sevLow      = "low"
	sevInfo     = "info"
)

// Severity keys, most severe first. Severity is always shown as an icon, a
// word and a color (sevKey, sevLabel and the .sev styles).
var severityKeys = []string{sevCritical, sevHigh, sevMedium, sevLow, sevInfo}

// sevKey normalizes a severity to one of severityKeys, or "none".
func sevKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case sevCritical, sevHigh, sevMedium, sevLow, sevInfo:
		return s
	case "informational":
		return sevInfo
	}
	return "none"
}

// sevLabel is the word shown for a severity: "Critical".
func sevLabel(s string) string {
	switch k := sevKey(s); k {
	case "none":
		return "Unknown"
	default:
		return upperFirst(k)
	}
}

// Status tones: ok is verified passing (green), rule is decided by a rule and
// not measured (teal, never the green of a pass), bad is a failure (red),
// warn needs a look (amber), off is not measured or not applicable (gray
// streaks) and neutral is a plain fact.
const (
	toneOK      = "ok"
	toneRule    = "rule"
	toneBad     = "bad"
	toneWarn    = "warn"
	toneOff     = "off"
	toneNeutral = "neutral"
)

// statusTones maps every status word the console shows to its tone, so a
// status looks the same on every page.
var statusTones = map[string]string{
	// detection coverage (ADR-0018): never green without evidence
	StatusMeets: toneOK, StatusDeterministic: toneRule, StatusBelow: toneWarn, StatusUnmeasured: toneOff,
	"not deployed": toneBad, "disabled": toneBad,
	// posture results
	"pass": toneOK, "fail": toneBad, resultWarn: toneWarn, "error": toneBad, "skip": toneOff,
	// approvals
	"pending": toneWarn, "approved": toneNeutral, "used": toneNeutral, "denied": toneNeutral, "expired": toneWarn,
	// compliance evidence (ADR-0021)
	"evidence": toneOK, "gap": toneWarn, "not-applicable": toneOff,
	// skill and MCP server trust
	"trusted": toneOK, "revoked": toneBad, "reevaluate": toneWarn, "unknown": toneWarn,
	// alert rules
	"firing": toneWarn, "quiet": toneNeutral, "never": toneOff, "muted": toneOff,
	// red-team gates and plugins
	"passed": toneOK, "failed": toneBad, "not run": toneOff, "ready": toneOK, "not ready": toneBad,
	"verified": toneOK, "unverified": toneWarn,
	// data sources
	"connected": toneOK, "not connected": toneOff, "unavailable": toneBad,
}

// statusWords are status labels that are not the status key in sentence case.
// A detection decided by a deterministic control reads "Rule-based" on every
// page; the key stays "deterministic" in links, downloads and the API.
var statusWords = map[string]string{
	"not-applicable": "Not applicable", "never": "Never fired", "reevaluate": "Re-evaluate", "used": "Approved and used",
	StatusDeterministic: "Rule-based", "evidence": "Evidence found",
}

// tone is the tone of a status word; an unknown word is neutral.
func tone(status string) string {
	if t, ok := statusTones[strings.ToLower(status)]; ok {
		return t
	}
	return toneNeutral
}

// statusLabel is the word shown for a status, in sentence case.
func statusLabel(status string) string {
	s := strings.ToLower(status)
	if w, ok := statusWords[s]; ok {
		return w
	}
	return upperFirst(strings.ReplaceAll(s, "-", " "))
}

func upperFirst(s string) string {
	for i, r := range s {
		return string(unicode.ToUpper(r)) + s[i+len(string(r)):]
	}
	return s
}

// agentName is the readable name of an agent: the last path segment of its
// SPIFFE id ("bot-1"). The full id is shown on hover.
func agentName(id string) string {
	rest, ok := strings.CutPrefix(id, "spiffe://")
	if !ok {
		return id
	}
	if i := strings.LastIndex(rest, "/"); i >= 0 && i < len(rest)-1 {
		return rest[i+1:]
	}
	return id
}

// fresh says how old the page's data is: "Updated 12s ago".
func fresh(d time.Duration) string {
	switch {
	case d < 5*time.Second:
		return "Updated just now"
	case d < time.Minute:
		return "Updated " + strconv.Itoa(int(d.Seconds())) + "s ago"
	}
	return "Updated " + ago(d)
}

// --- navigation ---

// NavItem is one navigation link; Count is shown only when something there
// needs action.
type NavItem struct {
	Name, Label, Href string
	Count             int
}

// NavGroup is a labeled group of the navigation. A collapsible group (More)
// opens when the current page is in it.
type NavGroup struct {
	Label       string
	Items       []NavItem
	Collapsible bool
	Open        bool
}

// navLayout is the navigation: about a dozen pages people use daily, the
// rest under More, and Settings at the foot.
var navLayout = []struct {
	label       string
	pages       []string
	collapsible bool
}{
	{"", []string{pageOverview}, false},
	{"Respond", []string{pageApprovals, pageIncidents, collFindings, "alerts", pageActivity, "tool-calls", pageQuarantines}, false},
	{"Protect", []string{pageAgents, pageInventory, pageSupply, pageIntel}, false},
	{"Test", []string{pageRedteam, pageDetectors}, false},
	{"Govern", []string{pageCompliance, pageAudit}, false},
	{"More", []string{pageRoutes, pageBenchmarks, pagePlugins}, true},
}

// NavCounts are the counts beside navigation items: pending approvals and
// critical or high findings of the last 24 hours.
type NavCounts struct {
	Approvals, Findings int
}

// buildNav lays out the navigation for the active page.
func buildNav(active string, c NavCounts) []NavGroup {
	counts := map[string]int{pageApprovals: c.Approvals, collFindings: c.Findings}
	out := make([]NavGroup, 0, len(navLayout))
	for _, g := range navLayout {
		ng := NavGroup{Label: g.label, Collapsible: g.collapsible}
		for _, p := range g.pages {
			ng.Items = append(ng.Items, NavItem{Name: p, Label: pageTitles[p], Href: pageHref(p), Count: counts[p]})
			if active == p || navParent[active] == p {
				ng.Open = true
			}
		}
		out = append(out, ng)
	}
	return out
}

// navCountsTTL matches the snapshot cache: counts are at most this old.
const navCountsTTL = 15 * time.Second

// navCache keeps the navigation counts between page loads.
type navCache struct {
	mu    sync.Mutex
	at    time.Time
	value NavCounts
}

// navCounts reads the navigation counts, at most every navCountsTTL. A
// source that is not configured or fails counts nothing: no badge is shown.
func (s *Server) navCounts(ctx context.Context) NavCounts {
	s.nav.mu.Lock()
	defer s.nav.mu.Unlock()
	if !s.nav.at.IsZero() && s.now().Sub(s.nav.at) < navCountsTTL {
		return s.nav.value
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var c NavCounts
	if as, err := s.Data.Approvals(ctx); err == nil {
		c.Approvals = len(BuildApprovals(as).Pending)
	}
	if fs, err := s.Data.Facets(ctx, Search{Collection: collFindings, Query: urgentFindings}, []string{keySeverity}); err == nil {
		for _, v := range fs[keySeverity] {
			c.Findings += v.Count
		}
	}
	s.nav.at, s.nav.value = s.now(), c
	return c
}

// urgentFindings is the query behind the Findings count in the navigation
// and the overview: critical and high findings of the last 24 hours.
const urgentFindings = "severity>=high since:24h"

// --- role and mode badge ---

// Badge is the environment and role in the header ("Local · Approver"),
// with the sentence its tooltip says.
type Badge struct {
	Text, Tip string
}

func badge(mode string, u user) Badge {
	m, tip := "Local", "Local mode: this console reads a configuration directory and services on this machine."
	if mode == "cluster" {
		m, tip = "Cluster", "Cluster mode: this console reads the Kubernetes API, read-only."
	}
	role := "Viewer"
	tip += " You can view every page; approving held tool calls needs an approver group."
	if u.Approver {
		role = "Approver"
		tip = strings.TrimSuffix(tip, " You can view every page; approving held tool calls needs an approver group.") +
			" As an approver you can approve or deny held tool calls. Every other change goes through the audited command line."
	}
	return Badge{Text: m + " · " + role, Tip: tip}
}

// --- filter state in the URL ---

// filterSet returns the values of filter key, given repeated (?k=a&k=b) or
// comma-separated (?k=a,b), and whether the filter is negated ("is not":
// ?op.k=not).
func filterSet(q url.Values, key string) (vals []string, neg bool) {
	for _, v := range q[key] {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				vals = append(vals, p)
			}
		}
	}
	return vals, q.Get("op."+key) == "not" && len(vals) > 0
}

// FilterValue is one value of a filter menu, with how many rows have it.
type FilterValue struct {
	Value, Label string
	Count        int
	Selected     bool
}

// hiddenFields are the parameters a filter form carries so submitting it
// keeps the other filters: the keys in keep that q sets, except the ones
// named. Only known keys are carried, so a crafted link cannot make the page
// echo text of its choosing.
func hiddenFields(q url.Values, keep []string, except ...string) [][2]string {
	skip := map[string]bool{}
	for _, e := range except {
		skip[e] = true
	}
	var out [][2]string
	for _, k := range keep {
		if skip[k] {
			continue
		}
		for _, v := range q[k] {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}

// ViewTab is a default view of a list page: a name and the filters it sets.
type ViewTab struct {
	Name  string
	Query url.Values
}

// viewTabs links each default view, marking the one whose filters are
// exactly the current ones among keys. The first tab is "All".
func viewTabs(path string, q url.Values, keys []string, views ...ViewTab) []Link {
	same := func(v url.Values) bool {
		for _, k := range keys {
			if strings.Join(v[k], ",") != strings.Join(q[k], ",") {
				return false
			}
		}
		return true
	}
	out := make([]Link, 0, len(views))
	for _, v := range views {
		href := path
		if enc := v.Query.Encode(); enc != "" {
			href += "?" + enc
		}
		out = append(out, Link{Label: v.Name, Href: href, Current: same(v.Query)})
	}
	return out
}

// verdictWords say what the guard did, as a past-tense word.
var verdictWords = map[string]string{
	actAllow: "Allowed", "block": "Blocked", "require_approval": "Held", "redact": "Redacted", "flag": "Flagged",
}

// verdictLabel is the word shown for an action ("Blocked").
func verdictLabel(a string) string {
	if w, ok := verdictWords[strings.ToLower(a)]; ok {
		return w
	}
	return upperFirst(strings.ReplaceAll(a, "_", " "))
}

// Seg is one segment of a meter: where it starts and how wide it is, out
// of 1000, with its tone.
type Seg struct {
	X, W  int
	Class string
}

// segs lays out a meter of total from (count, tone) pairs, in order. A
// non-zero count is at least 1% wide so it stays visible.
func segs(total int, pairs ...any) []Seg {
	if total <= 0 {
		return nil
	}
	var out []Seg
	x := 0
	for i := 0; i+1 < len(pairs); i += 2 {
		n, _ := pairs[i].(int)
		cls, _ := pairs[i+1].(string)
		if n <= 0 {
			continue
		}
		w := max(10, n*1000/total)
		w = min(w, 1000-x)
		out = append(out, Seg{X: x, W: w, Class: cls})
		x += w
	}
	return out
}

// HBar is one row of a horizontal bar chart: a label, a count, its width
// out of 100 relative to the largest row, and the link to the rows counted.
type HBar struct {
	Key, Label, Href string
	Count, W         int
}

// hbars scales counts against the largest one.
func hbars(rows []HBar) []HBar {
	peak := 0
	for _, r := range rows {
		peak = max(peak, r.Count)
	}
	for i := range rows {
		if peak > 0 && rows[i].Count > 0 {
			rows[i].W = max(2, rows[i].Count*100/peak)
		}
	}
	return rows
}
