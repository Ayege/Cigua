package app

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// RuleToolCall is the Rego rule deciding agent tool calls.
const RuleToolCall = "cigua/agent/decision"

// DecideToolCall authorizes an agent's tool call against its AgentPolicy
// (identity, allowlists, argument constraints, human approval) and inspects
// the arguments with the same detectors as any other content.
type DecideToolCall struct {
	Policy  ports.PolicyDecider
	Inspect *InspectContent // optional: argument inspection (TOOL_CALL direction)
	// Plans enables plan conformance (Phase 17.6): a call outside the plan
	// the agent declared for its session needs approval and is reported as
	// a goal-hijack signal (CG-AG-001).
	Plans *PlanRegistry
	// Flow tracks untrusted content for information-flow control
	// (ADR-0016). Nil: no session provenance, but tool classes and the
	// egress allowlist still apply to the call itself.
	Flow *ProvenanceTracker
	// Grants tracks task grants (Phase 17.5).
	Grants *GrantLedger
	// Decisions records every tool-call decision (ADR-0029). Optional.
	Decisions *DecisionLog
	// Approvals resolves require_approval: an approved identical call is
	// allowed once, otherwise a pending approval is requested. Nil: the
	// verdict stays require_approval.
	Approvals *ApproveToolCalls
	// OwnPorts are the ports on which this process serves approvals. A tool
	// call that names one is blocked in every flow mode, so that an agent
	// does not decide its own held call through a tool.
	OwnPorts []string
	// OnDecided, if set, is told of every tool call decided. For metrics.
	OnDecided func(ToolCallOutcome)
}

// ToolCallOutcome is what metrics learn of a decided tool call: the agent
// and session, to count sessions by (never a metric label), and how flow
// control saw the call.
type ToolCallOutcome struct {
	Agent, Session string
	// FlowMode is the agent's flow mode (approve, strict or monitor), and
	// FlowHit whether the flow rule hit: also in monitor mode, where a hit
	// does not decide.
	FlowMode string
	FlowHit  bool
}

// callFacts are what the decision log keeps about how a call was decided.
type callFacts struct {
	flow    FlowFacts
	mode    string   // flow mode of the policy
	hits    []string // the flow rule's hits, also when they did not decide
	offPlan bool
	grantID string
	// sensitive is the text of the arguments that the inspection made here
	// reported as sensitive data (a caller that inspected them itself says
	// so on the call).
	sensitive    []string
	sensitiveAll bool
}

// offPlanScore is the CG-AG-001 score of a call outside the declared plan.
const offPlanScore = 0.8

// Decide returns the verdict for one tool call, after human approval, and
// records that final outcome. Policy errors fail closed.
func (uc *DecideToolCall) Decide(ctx context.Context, p domain.Profile, ap domain.AgentPolicy, call domain.ToolCall) (domain.Verdict, error) {
	var cf callFacts
	v, err := uc.decide(ctx, p, ap, call, &cf)
	if err == nil {
		uc.resolveApproval(ctx, call, &v, cf)
	}
	uc.Decisions.Record(ctx, toolCallEvent(call, v, cf))
	if uc.OnDecided != nil {
		uc.OnDecided(ToolCallOutcome{Agent: call.Agent, Session: call.Session, FlowMode: cf.mode, FlowHit: len(cf.hits) > 0})
	}
	return v, err
}

// resolveApproval turns require_approval into allow when a human approved
// this exact call, into block when a human denied it (the denial stands for
// the approval TTL), and otherwise requests (or finds) the pending approval.
// A store failure never allows the call; it is named in the reasons.
func (uc *DecideToolCall) resolveApproval(ctx context.Context, call domain.ToolCall, v *domain.Verdict, cf callFacts) {
	if uc.Approvals == nil || v.Action != domain.ActionRequireApproval {
		return
	}
	ok, id, err := uc.Approvals.Consume(ctx, call)
	if err == nil && ok {
		v.Action, v.ApprovalID = domain.ActionAllow, id
		v.Reasons = append(v.Reasons, "approved by a human (approval "+id+")")
		return
	}
	if err != nil {
		uc.Approvals.storeError("consume")
		v.Reasons = append(v.Reasons, "approval store error, the call stays held: "+err.Error())
	}
	a, err := uc.Approvals.Request(ctx, call, strings.Join(v.Reasons, "; "), holdDetail(call, *v, cf))
	switch {
	case err == nil:
		v.ApprovalID = a.ID
		v.Reasons = append(v.Reasons, "pending human approval "+a.ID)
	case errors.Is(err, ErrApprovalDenied):
		v.Action, v.ApprovalID = domain.ActionBlock, a.ID
		v.Reasons = append(v.Reasons, fmt.Sprintf("denied by %s (approval %s); the same call stays denied until %s",
			a.Approver, a.ID, a.Decided.Add(uc.Approvals.ttl()).UTC().Format(time.RFC3339)))
	case errors.Is(err, ErrApprovalLimit):
		v.Reasons = append(v.Reasons, "no approval was requested: "+err.Error())
	default:
		uc.Approvals.storeError("request")
		v.Reasons = append(v.Reasons, "no approval was requested (approval store error): "+err.Error())
	}
}

func (uc *DecideToolCall) decide(ctx context.Context, p domain.Profile, ap domain.AgentPolicy, call domain.ToolCall, cf *callFacts) (domain.Verdict, error) {
	v := domain.Verdict{RequestID: call.RequestID, Profile: p.Name}
	in := ToolCallInput{Call: newCallInput(call), Policy: newAgentPolicyInput(ap)}
	if call.Protocol == domain.ProtocolA2A && !domain.ValidSPIFFEID(call.Server) {
		// An A2A peer that is not a valid SPIFFE id is no allowed peer:
		// a dot segment or encoding must not reach a peer glob.
		in.Policy.AllowedPeers = []string{}
	}
	plan, ok, planErr := uc.Plans.Get(ctx, call.Agent, call.Session)
	switch {
	case planErr != nil:
		// Fail closed: an unreadable plan is an empty one, so the call is
		// outside it and needs a human.
		in.Plan = &PlanInput{Tools: []string{}}
	case ok:
		in.Plan = &PlanInput{Tools: list(plan.Tools)}
	}
	facts := uc.Flow.Assess(ctx, ap, call)
	cf.flow, cf.mode = facts, cmp.Or(ap.FlowMode, domain.FlowApprove)
	if facts.Unread {
		// Whoever asked has gone: nothing more is read, spent or requested
		// for the call, and facts that lack a destination allow nothing.
		v.Action, v.Fault = domain.ActionBlock, "the request ended"
		v.Reasons = []string{"flow control: the request ended before this call's arguments were read; blocked (fail closed)"}
		return v, nil
	}
	// A write of untrusted values makes its location untrusted.
	markErr := uc.Flow.MarkWritten(ctx, ap, call, facts)
	in.Flow = newFlowInput(cf.mode, facts)
	grant, covered := uc.Grants.Find(ap, call)
	if covered {
		cf.grantID = grant.ID
	}
	in.Grant = GrantInput{Required: ap.RequireGrant, Covered: covered, ID: grant.ID}
	input, err := inputMap(in)
	if err != nil {
		v.Action, v.Fault = domain.ActionBlock, "policy engine"
		v.Reasons = []string{"policy input error (fail closed): " + err.Error()}
		return v, nil
	}
	dec, err := uc.Policy.Decide(ctx, RuleToolCall, input)
	if err != nil {
		v.Action, v.Fault = domain.ActionBlock, "policy engine"
		v.Reasons = []string{"policy error (fail closed): " + err.Error()}
		return v, nil
	}
	v.Action, v.Reasons, v.DecisionID = dec.Action, dec.Reasons, dec.ID
	if planErr != nil {
		v.Fault = "plan store"
		v.Reasons = append(v.Reasons, "plan store error, the call is treated as outside the plan: "+planErr.Error())
	}
	if facts.StoreError {
		v.Fault = "flow state"
		v.Reasons = append(v.Reasons, "flow state could not be read; every argument counts as untrusted (fail closed)")
	}
	switch {
	case errors.Is(markErr, errUnreadWrites):
		// The files past the bound would not be marked, so dummy writes could
		// hide the one that matters.
		v.Action = domain.ActionBlock
		v.Reasons = append(v.Reasons, "flow control: this call's command line writes more files, or nests more launchers, than are read; blocked (fail closed)")
	case markErr != nil:
		// The written location could not be recorded: using it later would
		// launder the untrusted values written there.
		v.Action, v.Fault = domain.ActionBlock, "flow state"
		v.Reasons = append(v.Reasons, "flow state could not record the location this call writes; blocked (fail closed)")
	}
	if facts.Saturated && (facts.Class == domain.ClassPrivileged || facts.Class == domain.ClassEgress) {
		v.Reasons = append(v.Reasons, "this session's flow state is full (-flow-max-values); every argument counts as untrusted (fail closed)")
	}
	if facts.NoSession && flowConfigured(ap) {
		v.Reasons = append(v.Reasons, "the call carries no session id: its flow state is shared by every task of this agent")
	}
	if c, _ := dec.Extra["control"].(string); c != "" {
		v.Control = c
	}
	if fl, _ := dec.Extra["flow"].(map[string]any); fl != nil {
		cf.hits = toStrings(fl["hits"])
	}
	if covered && v.Action != domain.ActionBlock && !uc.Grants.Use(ctx, grant, call) {
		// Another replica used the last call of this grant first, or the
		// shared store is unreachable: fail closed (SEC-01).
		v.Action = domain.ActionBlock
		v.Reasons = append(v.Reasons, "grant "+grant.ID+" has no calls left (or its use could not be recorded): blocked")
	}
	if fl, _ := dec.Extra["flow"].(map[string]any); fl != nil && v.Action == domain.ActionRequireApproval && v.Control == "flow" && uc.Inspect != nil {
		// A flow decision is a deterministic goal-hijack signal.
		if d, f, ok := uc.Inspect.Report(ctx, "CG-AG-001", strings.Join(toStrings(fl["hits"]), "; "), toolCallContent(call, nil), v.Action); ok {
			d.Detector, f.Source = "cigua-flow", "cigua-flow"
			v.Detections, v.Findings = append(v.Detections, d), append(v.Findings, f)
		}
	}
	off, _ := dec.Extra["off_plan"].(bool)
	cf.offPlan = off
	if off && uc.Inspect != nil {
		if d, f, ok := uc.Inspect.Report(ctx, "CG-AG-001", "tool call outside the plan declared for session "+call.Session, toolCallContent(call, nil), v.Action); ok {
			d.Score = offPlanScore
			f.Score = offPlanScore
			v.Detections, v.Findings = append(v.Detections, d), append(v.Findings, f)
		}
	}
	if uc.namesOwnListener(call.Arguments) {
		v.Action, v.Control = domain.ActionBlock, domain.ControlPolicy
		v.Reasons = append(v.Reasons, "the call names the guard's own approval listener")
	}
	if v.Action == domain.ActionBlock {
		// A policy denial is a finding of its own (CG-AG-002 unauthorized
		// call, CG-AG-004 identity outside the policy, CG-AG-005 A2A peer).
		id, _ := dec.Extra["detection"].(string)
		if id == "" {
			id = "CG-AG-002"
		}
		uc.deny(ctx, &v, domain.DetectionID(id), call)
		return v, nil
	}

	if uc.Inspect != nil && v.Action != domain.ActionBlock && !call.ArgsInspected {
		body, _ := json.Marshal(call.Arguments)
		c := toolCallContent(call, body)
		c.ProgramArguments = ProgramArguments(ap, call.Server, call.Tool)
		iv, err := uc.Inspect.Inspect(ctx, p, c)
		if err != nil {
			return v, err
		}
		found, all := uc.Inspect.SensitiveText(string(body), iv)
		cf.sensitive, cf.sensitiveAll = found, all
		v = combine(v, iv)
	}
	return v, nil
}

// combine merges the inspection of a call's arguments into the policy
// verdict. The stricter of the two decides the action and names the control
// that decided (ADR-0018); on a tie the policy, which decided first, stands.
// An inspection that escalates without a finding (a failed detector under a
// closed failure mode) is the profile's rule: control policy.
func combine(v, iv domain.Verdict) domain.Verdict {
	v.Detections = append(v.Detections, iv.Detections...)
	v.Findings = append(v.Findings, iv.Findings...)
	v.FailedDetectors, v.Fault = iv.FailedDetectors, cmp.Or(v.Fault, iv.Fault)
	if iv.Action > v.Action {
		v.Action = iv.Action
		v.Reasons = append(v.Reasons, iv.Reasons...)
		v.Control = iv.Control
		if v.Control == "" {
			v.Control = domain.ControlPolicy
		}
	}
	// Redacting tool arguments silently changes semantics: block instead.
	if v.Action == domain.ActionRedact {
		v.Action = domain.ActionBlock
		v.Reasons = append(v.Reasons, "tool-call arguments cannot be redacted; blocked")
	}
	return v
}

// Unmatched returns the blocking verdict for a tool call from an identity
// that no AgentPolicy covers (zero trust), with a CG-AG-004 finding.
func (uc *DecideToolCall) Unmatched(ctx context.Context, p domain.Profile, call domain.ToolCall) domain.Verdict {
	v := domain.Verdict{RequestID: call.RequestID, Profile: p.Name, Action: domain.ActionBlock,
		Reasons: []string{"no AgentPolicy for identity \"" + call.Agent + "\" (zero trust)"}}
	uc.deny(ctx, &v, "CG-AG-004", call)
	uc.Decisions.Record(ctx, toolCallEvent(call, v, callFacts{}))
	return v
}

// deny records the finding for a policy denial and publishes it.
func (uc *DecideToolCall) deny(ctx context.Context, v *domain.Verdict, id domain.DetectionID, call domain.ToolCall) {
	if uc.Inspect == nil || uc.Inspect.Catalog == nil {
		return
	}
	if _, ok := uc.Inspect.Catalog.Lookup(id); !ok {
		return
	}
	d := domain.Detection{ID: id, Score: 1, Detector: "cigua-agent-policy", Message: strings.Join(v.Reasons, "; ")}
	c := toolCallContent(call, nil)
	f := uc.Inspect.findingFor(d, c, v.Action, uc.Inspect.Clock.Now())
	f.Attributes["tool"], f.Attributes["server"] = domain.CapField(call.Tool), domain.CapField(call.Server)
	v.Detections = append(v.Detections, d)
	v.Findings = append(v.Findings, f)
	if err := uc.Inspect.publishOwn(ctx, c, v.Action, f); err != nil {
		v.Reasons = append(v.Reasons, "publish failed: "+err.Error())
	}
}

// flowConfigured reports a policy that uses information-flow control.
func flowConfigured(ap domain.AgentPolicy) bool {
	return len(ap.ToolClasses) > 0 || ap.FlowMode != "" || ap.FlowMatch != "" || len(ap.EgressDestinations) > 0 || len(ap.CallOrder) > 0 || len(ap.Definitions) > 0
}

func orStar(s string) string {
	if s == "" {
		return "*"
	}
	return s
}

// toolCallContent is the content for findings and argument inspection of a
// tool call (one place for the attributes every report carries).
func toolCallContent(call domain.ToolCall, body []byte) domain.Content {
	attrs := map[string]string{AttrAgent: call.Agent, AttrSession: call.Session, "tool": call.Tool, "server": call.Server}
	if call.SessionSource != "" {
		attrs[AttrSessionSource] = string(call.SessionSource)
	}
	return domain.Content{RequestID: call.RequestID, Direction: domain.DirectionToolCall, Protocol: call.Protocol, Body: body,
		Attributes: attrs, UntrustedInputs: call.UntrustedInputs}
}
