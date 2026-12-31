package console

import (
	"sort"
	"strconv"
	"strings"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

// Tables of each list page for CSV and JSON downloads (export.go). Columns
// carry what the page shows, as plain values. Never exported: tool-call
// arguments of approvals, prompts and canaries of probes, credentials of
// any kind (none reach the console's views).

func assetTable(as []v1alpha1.AIAsset) ExportTable {
	t := ExportTable{Header: cols("kind name namespace location source digest properties")}
	for _, a := range as {
		t.Rows = append(t.Rows, []string{a.Spec.Kind, a.Spec.Name, a.Namespace, a.Spec.Location, a.Spec.Source, a.Spec.Digest, kv(a.Spec.Properties)})
	}
	return t
}

func resultRows(rs []ReportResult) ExportTable {
	t := ExportTable{Header: cols("policy rule result severity resource namespace message remediation")}
	for _, r := range rs {
		t.Rows = append(t.Rows, []string{r.Policy, r.Rule, r.Result, r.Severity, r.Resource, r.Namespace, r.Message, r.Remediation})
	}
	return t
}

// kv is a map as sorted key=value pairs.
func kv(m map[string]string) string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return cellList(out)
}

// cols is a header from space-separated column names.
func cols(names string) []string { return strings.Fields(names) }

func named(name string, t ExportTable) ExportTable {
	t.Name = name
	return t
}

// Tables implements tabular.
func (l CoverageList) Tables() []ExportTable {
	t := ExportTable{Name: pageDetectors, Header: cols("id title category severity status detector suite f1 recall fpr directions bring_your_own refused")}
	for _, r := range l.Shown {
		t.Rows = append(t.Rows, []string{r.ID, r.Title, r.Category, r.Severity, r.Status, r.Detector, r.Suite, cellRate(r.F1, r.NoRecall), cellRate(r.Recall, r.NoRecall), cellRate(r.FPR, r.NoFPR), cellList(r.Directions),
			r.BringYourOwn, cellBool(r.Refused)})
	}
	return []ExportTable{t}
}

// Tables implements tabular.
func (v InventoryView) Tables() []ExportTable {
	reg := ExportTable{Name: "register", Header: cols("name namespace owner purpose risk_tier data_categories controls missing expires")}
	for _, r := range v.Register {
		reg.Rows = append(reg.Rows, []string{r.Asset.Spec.Name, r.Asset.Namespace, r.Reg.Owner, r.Reg.Purpose, r.Reg.RiskTier, cellList(r.Reg.DataCategories), cellList(r.Reg.Controls), cellList(r.Missing), r.Expires})
	}
	return []ExportTable{named("assets", assetTable(v.Assets)), named("posture", resultRows(v.Findings)), reg}
}

// Tables implements tabular.
func (v AuditView) Tables() []ExportTable {
	t := ExportTable{Name: pageAudit, Header: cols("seq time actor action subject detail hash prev")}
	for _, e := range v.Entries {
		t.Rows = append(t.Rows, []string{strconv.FormatUint(e.Seq, 10), cellTime(e.Record.Time), e.Record.Actor, e.Record.Action, e.Record.Subject, kv(e.Record.Detail), e.Hash, e.Prev})
	}
	return []ExportTable{t}
}

// Tables implements tabular.
func (v BenchView) Tables() []ExportTable {
	t := ExportTable{Name: "benchmarks", Header: cols("detector version suite suite_version created samples errors threshold p95_ms ids ids_meeting_target latest")}
	for _, r := range v.Rows {
		t.Rows = append(t.Rows, []string{r.Detector, r.Version, r.Suite, r.SuiteVer, cellTime(r.Created), strconv.Itoa(r.Samples), strconv.Itoa(r.Errors),
			cellFloat(r.Threshold), strconv.FormatInt(r.P95.Milliseconds(), 10), strconv.Itoa(r.IDs), strconv.Itoa(r.Meets), cellBool(r.Latest)})
	}
	return []ExportTable{t}
}

// Tables implements tabular.
func (v IntelView) Tables() []ExportTable {
	adv := ExportTable{Name: "advisories", Header: cols("id aliases summary severity malicious packages published modified")}
	for _, a := range v.Advisories {
		var pkgs []string
		for _, p := range a.Affected {
			pkgs = append(pkgs, p.Ecosystem+"/"+p.Name)
		}
		adv.Rows = append(adv.Rows, []string{a.ID, cellList(a.Aliases), a.Summary, a.Severity.String(), cellBool(a.Malicious), cellList(pkgs), cellTime(a.Published), cellTime(a.Modified)})
	}
	aff := ExportTable{Name: "affected", Header: cols("asset namespace package version advisories malicious fixed_in severity")}
	for _, a := range v.Affected {
		p := a.Asset.Spec.Properties
		aff.Rows = append(aff.Rows, []string{a.Asset.Spec.Name, a.Asset.Namespace, p["ecosystem"] + "/" + p["package"], p["version"], a.Advisories, a.Malicious, a.FixedIn, a.Severity})
	}
	return []ExportTable{adv, aff}
}

// Tables implements tabular (metadata only: prompts and canaries are not
// part of the console's probe library).
func (v LibraryView) Tables() []ExportTable {
	t := ExportTable{Name: "probes", Header: cols("id detection category source suites tags turns")}
	for _, p := range v.Probes {
		t.Rows = append(t.Rows, []string{p.ID, p.Detection, p.Category, p.Source, cellList(p.Suites), cellList(p.Tags), strconv.Itoa(p.Turns)})
	}
	return []ExportTable{t}
}

// Tables implements tabular.
func (v RoutesView) Tables() []ExportTable {
	t := ExportTable{Name: "routes", Header: cols("name namespace httproute profile protocols failure_mode meets_target deterministic below_target not_measured not_deployed disabled out_of_scope risks")}
	for _, r := range v.Routes {
		p := r.Policy
		c := func(k string) string { return strconv.Itoa(r.Counts[k]) }
		t.Rows = append(t.Rows, []string{p.Name, p.Namespace, p.Spec.TargetRef, p.Spec.Profile, cellList(routeProtocols(p)), p.Spec.FailureMode,
			c(StatusMeets), c(StatusDeterministic), c(StatusBelow), c(StatusUnmeasured), c("not deployed"), c("disabled"), strconv.Itoa(r.OutOfScope), cellList(r.RiskMessages())})
	}
	return []ExportTable{t}
}

// Tables implements tabular.
func (d RouteDetail) Tables() []ExportTable {
	t := ExportTable{Name: "detections", Header: cols("id title severity enabled action threshold rating run_by deployed f1 fpr bring_your_own refused")}
	for _, r := range d.Rows {
		t.Rows = append(t.Rows, []string{r.ID, r.Title, r.Severity, cellBool(r.Enabled), r.Action, r.Threshold, r.Status, r.ServedBy, cellBool(r.Deployed), cellRate(r.F1, r.NoRecall), cellRate(r.FPR, r.NoFPR),
			r.BringYourOwn, cellBool(r.Refused)})
	}
	return []ExportTable{t}
}

// Tables implements tabular.
func (v PluginsView) Tables() []ExportTable {
	t := ExportTable{Name: "plugins", Header: cols("name namespace kind ready verified image pinned endpoint detection_ids ids_meeting_target shadow")}
	for _, r := range v.Plugins {
		p := r.Plugin
		t.Rows = append(t.Rows, []string{p.Name, p.Namespace, p.Spec.Kind, cellBool(p.Status.Ready), cellBool(p.Status.Verified), p.Spec.Image, cellBool(r.Pinned),
			p.Spec.Endpoint, cellList(r.IDs), strconv.Itoa(r.Covered), cellBool(p.Spec.Shadow)})
	}
	return []ExportTable{t}
}

// Tables implements tabular.
func (v SupplyView) Tables() []ExportTable {
	trust := ExportTable{Name: keyTrust, Header: cols("name digest state reason actor time")}
	for _, d := range v.Trust {
		trust.Rows = append(trust.Rows, []string{d.Name, d.Digest, string(d.State), d.Reason, d.Actor, cellTime(d.Time)})
	}
	pol := ExportTable{Name: "admission-policies", Header: cols("name namespace images require_signature attestations mode enforced enforcement_reason enforcement_message")}
	for _, p := range v.Policies {
		pol.Rows = append(pol.Rows, []string{p.Name, p.Namespace, cellList(p.Spec.ImageReferences), cellBool(p.Spec.RequireSignature), cellList(p.Spec.RequiredAttestations), p.Spec.Mode, p.State, p.Reason, p.Message})
	}
	return []ExportTable{named("artifacts", assetTable(v.Artifacts)), trust, named("malicious", assetTable(v.Malicious)), pol, named("checks", resultRows(v.AdmissionRows))}
}

// Tables implements tabular.
func (v AgentsView) Tables() []ExportTable {
	pol := ExportTable{Name: "policies", Header: cols("name namespace agents profile default_action allow require_approval deny require_grant allowed_peers risks")}
	rules := func(rs []v1alpha1.ToolRule) string {
		out := make([]string, 0, len(rs))
		for _, r := range rs {
			out = append(out, rule(r))
		}
		return cellList(out)
	}
	for _, p := range v.Policies {
		s := p.Spec
		pol.Rows = append(pol.Rows, []string{p.Name, p.Namespace, cellList(s.Agents), s.Profile, defaultAction(s.DefaultAction), rules(s.Allow), rules(s.RequireApproval), rules(s.Deny),
			cellBool(s.RequireGrant), cellList(s.AllowedPeers), cellList(riskMessages(v.RisksOf(p)))})
	}
	prof := ExportTable{Name: "profiles", Header: cols("name namespace default_action rules fail_on allowed_render_domains")}
	for _, p := range v.Profiles {
		prof.Rows = append(prof.Rows, []string{p.Name, p.Namespace, defaultAction(p.Spec.DefaultAction), strconv.Itoa(len(p.Spec.Detections)), p.Spec.FailOn, cellList(p.Spec.AllowedRenderDomains)})
	}
	return []ExportTable{pol, named("unpolicied", assetTable(v.Unpolicied)), prof}
}

// Tables implements tabular.
func (v CampaignsView) Tables() []ExportTable {
	t := ExportTable{Name: "campaigns", Header: cols("name namespace target suites schedule risk_score baseline gate attempted succeeded errored success_rate library_version last_run")}
	for _, c := range v.Campaigns {
		k := c.Campaign
		risk, base, last := "", "", ""
		if k.Status.RiskScore != nil {
			risk = strconv.Itoa(*k.Status.RiskScore)
		}
		if k.Spec.Baseline != nil {
			base = strconv.Itoa(*k.Spec.Baseline)
		}
		if k.Status.LastRun != nil {
			last = cellTime(k.Status.LastRun.Time)
		}
		t.Rows = append(t.Rows, []string{k.Name, k.Namespace, c.Target(), cellList(k.Spec.Suites), k.Spec.Schedule, risk, base, gateOf(c),
			strconv.Itoa(k.Status.Attempted), strconv.Itoa(k.Status.Succeeded), strconv.Itoa(k.Status.Errored), cellFloat(c.SuccessRate), k.Status.LibraryVersion, last})
	}
	return []ExportTable{t}
}

// Tables implements tabular.
func (v QuarantinesView) Tables() []ExportTable {
	q := ExportTable{Name: tblQuarantines, Header: cols("agent reason by since until source")}
	for _, x := range v.Quarantines {
		q.Rows = append(q.Rows, []string{x.Agent, x.Reason, x.By, cellTime(x.Since), cellTime(x.Until), x.Source})
	}
	g := ExportTable{Name: "grants", Header: cols("name agent tools session max_calls data_scopes granted_by expires")}
	for _, x := range v.Grants {
		g.Rows = append(g.Rows, []string{x.Name, x.Agent, cellList(x.Tools), x.Session, strconv.Itoa(x.MaxCalls), cellList(x.DataScopes), x.GrantedBy, cellTime(x.ExpiresAt)})
	}
	return []ExportTable{q, g}
}

// Tables implements tabular. Tool-call arguments are never exported: they
// may hold the data the approval protects.
func (v ApprovalsView) Tables() []ExportTable {
	rows := func(name string, as []domain.Approval) ExportTable {
		t := ExportTable{Name: name, Header: cols("id agent server tool status reason approver decided_by created decided expires")}
		for _, a := range as {
			t.Rows = append(t.Rows, []string{a.ID, a.Agent, a.Server, a.Tool, string(a.Status), a.ShownText(a.Reason), a.Approver, a.DecidedBy, cellTime(a.Created), cellTime(a.Decided), cellTime(a.ExpiresAt)})
		}
		return t
	}
	return []ExportTable{rows("pending", v.Pending), rows("decided", v.Decided)}
}

// Tables implements tabular.
func (v AlertsView) Tables() []ExportTable {
	r := ExportTable{Name: "rules", Header: cols("name state view query threshold window cooldown severity channels last_fired")}
	for _, x := range v.Rules {
		r.Rows = append(r.Rows, []string{x.Name, x.State, x.View, x.Query, strconv.Itoa(x.Threshold), x.Window, x.Cooldown, x.Severity, cellList(x.Channels), cellTime(x.LastFired)})
	}
	s := ExportTable{Name: "suppressions", Header: cols("id active collection query reason by created expires")}
	for _, x := range append(append([]Suppression(nil), v.Active...), v.Expired...) {
		s.Rows = append(s.Rows, []string{x.ID, cellBool(x.Active), x.Collection, x.Query, x.Reason, x.By, cellTime(x.Created), cellTime(x.Expires)})
	}
	return []ExportTable{r, s}
}

// Tables implements tabular.
func (v ToolCallsView) Tables() []ExportTable {
	rows := func(name string, rs []ToolRow) ExportTable {
		t := ExportTable{Name: name, Header: []string{strings.TrimSuffix(name, "s"), "calls", "blocked", "approval", fieldSince}}
		for _, r := range rs {
			t.Rows = append(t.Rows, []string{r.Name, strconv.Itoa(r.Total), strconv.Itoa(r.Blocked), strconv.Itoa(r.Approval), v.Since})
		}
		return t
	}
	return []ExportTable{rows("tools", v.Tools), rows("servers", v.Servers), rows("agents", v.Agents)}
}
