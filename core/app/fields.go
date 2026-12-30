package app

import (
	"strconv"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// The field registries for findings and decisions (ADR-0028): the single
// source for what can be queried, indexed and faceted. `cigua findings
// --fields`, `GET /v1/fields`, the console filter bar and the store indexes
// all read these lists.

func one(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func ids(xs []domain.DetectionID) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = string(x)
	}
	return out
}

// FindingFields is the finding registry; catalog mappings (OWASP, ATLAS)
// are derived from the detection id.
func FindingFields(cat *domain.Catalog) *FieldSet[domain.Finding] {
	entry := func(f domain.Finding) domain.CatalogEntry {
		if cat == nil {
			return domain.CatalogEntry{}
		}
		e, _ := cat.Lookup(f.DetectionID)
		return e
	}
	attr := func(k string) func(domain.Finding) []string {
		return func(f domain.Finding) []string { return one(f.Attributes[k]) }
	}
	type F = Field[domain.Finding]
	return NewFieldSet("findings",
		func(f domain.Finding) string { return f.ID },
		func(f domain.Finding) time.Time { return f.Time },
		func(f domain.Finding) []string { return []string{f.Title, f.Message, f.Evidence, f.Remediation} },
		F{Name: "detection", Desc: "catalog id (CG-PI-001)", Indexed: true, Get: func(f domain.Finding) []string { return one(string(f.DetectionID)) }},
		F{Name: "category", Desc: "detection category", Indexed: true, Get: func(f domain.Finding) []string { return one(string(f.Category)) }},
		F{Name: "severity", Desc: "info, low, medium, high, critical (ordered)", Kind: FieldSeverity, Indexed: true, Get: func(f domain.Finding) []string { return one(f.Severity.String()) }},
		F{Name: "action", Desc: "allow, flag, redact, require_approval, block (ordered)", Kind: FieldAction, Indexed: true, Get: func(f domain.Finding) []string { return one(f.Action.String()) }},
		F{Name: "source", Desc: "detector, scanner or rule", Indexed: true, Get: func(f domain.Finding) []string { return one(f.Source) }},
		F{Name: "owasp", Desc: "OWASP LLM Top 10 2025 id (LLM01:2025)", Indexed: true, Get: func(f domain.Finding) []string { return entry(f).OWASPLLM }},
		F{Name: "owasp_2026", Desc: "OWASP LLM Top 10 2026 id (LLM03:2026)", Indexed: true, Get: func(f domain.Finding) []string { return entry(f).OWASPLLM2026 }},
		F{Name: "agentic", Desc: "OWASP Agentic Top 10 id (ASI01)", Indexed: true, Get: func(f domain.Finding) []string { return entry(f).OWASPAgentic }},
		F{Name: "atlas", Desc: "MITRE ATLAS technique", Indexed: true, Get: func(f domain.Finding) []string { return entry(f).ATLASIDs() }},
		F{Name: "agent", Desc: "workload identity (SPIFFE id)", Indexed: true, Get: attr(AttrAgent)},
		F{Name: "route", Desc: "gateway route", Indexed: true, Get: func(f domain.Finding) []string {
			if r := f.Attributes["route"]; r != "" {
				return one(r)
			}
			return one(f.Resource.Location)
		}},
		F{Name: "tool", Desc: "tool name", Indexed: true, Get: attr("tool")},
		F{Name: "server", Desc: "MCP server or tool provider", Indexed: true, Get: attr("server")},
		F{Name: AttrDirection, Desc: "PROMPT, RESPONSE, TOOL_CALL, TOOL_RESULT", Indexed: true, Get: attr(AttrDirection)},
		F{Name: AttrProtocol, Desc: "LLM_CHAT, MCP, A2A", Indexed: true, Get: attr(AttrProtocol)},
		F{Name: "control", Desc: "which control decided: flow, policy, approval, detector", Indexed: true, Get: attr("control")},
		F{Name: "coverage", Desc: "measured detector status: covered, below-target, unmeasured", Indexed: true, Get: attr("coverage_status")},
		F{Name: "resource_kind", Desc: "content, file, model, mcp_server, skill, ...", Indexed: true, Get: func(f domain.Finding) []string { return one(f.Resource.Kind) }},
		F{Name: "resource", Desc: "resource name", Get: func(f domain.Finding) []string { return one(f.Resource.Name) }},
		F{Name: "location", Desc: "path, URL or namespace/name", Get: func(f domain.Finding) []string { return one(f.Resource.Location) }},
		F{Name: "model", Desc: "model name", Get: attr("model")},
		F{Name: "request", Desc: "request id", Get: attr("request_id")},
		F{Name: "uid", Desc: "finding id", Get: func(f domain.Finding) []string { return one(f.ID) }},
		F{Name: "score", Desc: "detector score 0..1 (ordered)", Kind: FieldNumber, Get: func(f domain.Finding) []string {
			return one(strconv.FormatFloat(f.Score, 'f', -1, 64))
		}},
	)
}

// fieldProfile names the profile field.
const fieldProfile = "profile"

// DecisionFields is the decision registry.
func DecisionFields() *FieldSet[domain.DecisionEvent] {
	type F = Field[domain.DecisionEvent]
	str := func(get func(domain.DecisionEvent) string) func(domain.DecisionEvent) []string {
		return func(d domain.DecisionEvent) []string { return one(get(d)) }
	}
	return NewFieldSet("decisions",
		func(d domain.DecisionEvent) string { return d.ID },
		func(d domain.DecisionEvent) time.Time { return d.Time },
		func(d domain.DecisionEvent) []string { return d.Reasons },
		F{Name: "kind", Desc: "inspection, tool_call, approval_requested, approval_decided, approval_used, grant_created, grant_used, plan_submitted, quarantined, released, quarantine_ended, playbook_run, playbook_dry_run, playbook_limited, suppression_created, suppression_removed, alert_fired, alert_delivered, alert_delivery_failed, shadow_disagreement, bench_regression, a2a_delegated, scan_failed", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return string(d.Kind) })},
		F{Name: "action", Desc: "allow, flag, redact, require_approval, block (ordered)", Kind: FieldAction, Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.Action.String() })},
		F{Name: "control", Desc: "flow, policy, approval, detector", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.Control })},
		F{Name: "agent", Desc: "workload identity (SPIFFE id)", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.Agent })},
		F{Name: "session", Desc: "task or session id", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.Session })},
		F{Name: "route", Desc: "gateway route", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.Route })},
		F{Name: "tool", Desc: "tool name", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.Tool })},
		F{Name: "server", Desc: "MCP server or tool provider", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.Server })},
		F{Name: "class", Desc: "tool class: read, write, egress, privileged", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return string(d.ToolClass) })},
		F{Name: "detection", Desc: "catalog id fired", Indexed: true, Get: func(d domain.DecisionEvent) []string { return ids(d.Detections) }},
		F{Name: "coverage", Desc: "worst measured detector status among fired ids", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.CoverageStatus })},
		F{Name: "untrusted", Desc: "true when the session had read untrusted content", Kind: FieldBool, Indexed: true, Get: str(func(d domain.DecisionEvent) string { return strconv.FormatBool(d.Untrusted) })},
		F{Name: "off_plan", Desc: "true for a call outside the declared plan", Kind: FieldBool, Indexed: true, Get: str(func(d domain.DecisionEvent) string { return strconv.FormatBool(d.OffPlan) })},
		F{Name: "actor", Desc: "who made a state change", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.Actor })},
		F{Name: "decided_by", Desc: "person an approver key named for an approval decision", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.DecidedBy })},
		F{Name: "detector", Desc: "detector plugin of a shadow disagreement or Bench regression", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.Detector })},
		F{Name: "live_action", Desc: "action actually taken, for a shadow disagreement", Kind: FieldAction, Get: str(func(d domain.DecisionEvent) string {
			if d.Kind != domain.KindShadowDisagreement {
				return ""
			}
			return d.LiveAction.String()
		})},
		F{Name: AttrDirection, Desc: "PROMPT, RESPONSE, TOOL_CALL, TOOL_RESULT", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return string(d.Direction) })},
		F{Name: AttrProtocol, Desc: "LLM_CHAT, MCP, A2A", Get: str(func(d domain.DecisionEvent) string { return string(d.Protocol) })},
		F{Name: fieldProfile, Desc: "SecurityProfile", Get: str(func(d domain.DecisionEvent) string { return d.Profile })},
		F{Name: "flow_mode", Desc: "flow mode of the agent's policy: approve, strict, monitor", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.FlowMode })},
		F{Name: "provenance", Desc: "label of inspected content: trusted, user, unknown, model, untrusted", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.Provenance })},
		F{Name: "tainted_name", Desc: "true when the tool's name came from untrusted content", Kind: FieldBool, Get: str(func(d domain.DecisionEvent) string { return strconv.FormatBool(d.TaintedName) })},
		F{Name: "tainted_arg", Desc: "argument name that came from untrusted content", Get: func(d domain.DecisionEvent) []string { return d.TaintedArgs }},
		F{Name: "destination", Desc: "host or e-mail domain found in the call arguments", Get: func(d domain.DecisionEvent) []string { return d.Destinations }},
		F{Name: "off_allowlist", Desc: "destination outside the egress allowlist", Get: func(d domain.DecisionEvent) []string { return d.OffAllowlist }},
		F{Name: "flow_hit", Desc: "a hit of the flow rule, also in monitor mode", Get: func(d domain.DecisionEvent) []string { return d.FlowHits }},
		F{Name: "flow_match", Desc: "flow match mode of the agent's policy: taint, explained", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.FlowMatch })},
		F{Name: "unexplained_arg", Desc: "argument no user input, trusted instruction or policy constant explains", Get: func(d domain.DecisionEvent) []string { return d.UnexplainedArgs }},
		F{Name: "unsourced_id", Desc: "argument holding an identifier or e-mail address no content the session read carries (after untrusted content)", Get: func(d domain.DecisionEvent) []string { return d.UnsourcedIDs }},
		F{Name: "flow_saturated", Desc: "true when the session's flow state reached its bound (every argument counted as tainted)", Kind: FieldBool, Get: str(func(d domain.DecisionEvent) string { return strconv.FormatBool(d.FlowSaturated) })},
		F{Name: "no_session", Desc: "true for a tool call without a session id", Kind: FieldBool, Get: str(func(d domain.DecisionEvent) string { return strconv.FormatBool(d.NoSession) })},
		F{Name: "unknown_session", Desc: "true for a call in a session the guard never saw, after the agent read untrusted content in another session", Kind: FieldBool, Get: str(func(d domain.DecisionEvent) string { return strconv.FormatBool(d.UnknownSession) })},
		F{Name: "session_source", Desc: "where the session id came from: claim, gateway, connection, key, client; unsigned when its AgentPolicy names session keys and no claim came; client_ignored when the client named one its AgentPolicy does not accept", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return string(d.SessionSource) })},
		F{Name: "parent_source", Desc: "where a tool call's parent session came from: claim, client, seen (the caller's identity was recorded in it, gateway and key sessions); or why it was ignored: unsigned, client_ignored, unseen", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return string(d.ParentSource) })},
		F{Name: "parent_agent", Desc: "agent of the parent session a tool call named (a sub-agent)", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.ParentAgent })},
		F{Name: "parent_session", Desc: "parent session a tool call named (a sub-agent)", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.ParentSession })},
		F{Name: "root_session", Desc: "root session a signed session claim names (txn)", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.RootSession })},
		F{Name: "a2a_delegated_by", Desc: "AgentPolicy whose a2a.delegates let the caller use another identity's A2A contexts or tasks", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.A2ADelegatedBy })},
		F{Name: "provenance_error", Desc: "flow state could not be recorded or read: record, lookup", Indexed: true, Get: str(func(d domain.DecisionEvent) string { return d.ProvenanceError })},
		F{Name: "grant", Desc: "grant id used", Get: str(func(d domain.DecisionEvent) string { return d.GrantID })},
		F{Name: "approval", Desc: "approval id", Get: str(func(d domain.DecisionEvent) string { return d.ApprovalID })},
		F{Name: "args_digest", Desc: "sha256 of the call arguments", Get: str(func(d domain.DecisionEvent) string { return d.ArgsDigest })},
		F{Name: "request", Desc: "request id", Get: str(func(d domain.DecisionEvent) string { return d.RequestID })},
		F{Name: "uid", Desc: "decision id", Get: str(func(d domain.DecisionEvent) string { return d.ID })},
	)
}
