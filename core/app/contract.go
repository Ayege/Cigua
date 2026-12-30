package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// The typed contracts of the rules (ADR-0040): the runtime rule
// (RuleRuntimeDecision), the tool-call rule (RuleToolCall), admission
// (RuleAdmission), the CI gate (RuleCIGate), the red-team gate
// (RuleRedTeamGate), the Bench gate (RuleBenchGate) and posture
// (RulePosture). Each input's JSON Schema is policies/schemas/<name>.json
// (opa.InputSchemas names them); the OPA adapter type-checks the Rego bundle
// against it, and its tests check the schema against these types and the
// tool-call rule's output against ToolCallOutput.

// RuntimeInput is the input of RuleRuntimeDecision. It is built on every
// inspection, so asMap converts it, not inputMap.
type RuntimeInput struct {
	Profile         RuntimeProfileInput `json:"profile"`
	Content         ContentInput        `json:"content"`
	Detections      []DetectionInput    `json:"detections"`
	FailedDetectors []string            `json:"failed_detectors"`
	// Session is set when the profile turns sessions on and the content
	// belongs to one (ADR-0036).
	Session *SessionInput `json:"session,omitempty"`
}

// RuntimeProfileInput is the SecurityProfile as the runtime rule reads it:
// ProfileInput with the rules that decide a detection.
type RuntimeProfileInput struct {
	Name              string                      `json:"name"`
	DefaultAction     string                      `json:"default_action"`
	FailureMode       string                      `json:"failure_mode"`
	Rules             map[string]RuntimeRuleInput `json:"rules"`
	FailOn            string                      `json:"fail_on"`
	MaxRiskScore      int                         `json:"max_risk_score"`
	MaxRiskRegression int                         `json:"max_risk_regression"`
	AllowedTopics     []string                    `json:"allowed_topics"`
	BlockedTopics     []string                    `json:"blocked_topics"`
}

// RuntimeRuleInput is one detection rule of the profile. It has no
// action_set and no severity: those are for the file gate (RuleInput).
type RuntimeRuleInput struct {
	Enabled      bool    `json:"enabled"`
	Action       string  `json:"action"`
	Threshold    float64 `json:"threshold"`
	MinDetectors int     `json:"min_detectors"`
}

// ContentInput describes the inspected content, never its text.
type ContentInput struct {
	Direction string `json:"direction"`
	Protocol  string `json:"protocol"`
	// Attributes are open: the request's own (model, route, tool, agent)
	// and those the profile adds.
	Attributes  map[string]string `json:"attributes"`
	Bytes       int               `json:"bytes"`
	WindowBytes int               `json:"window_bytes"`
}

// DetectionInput is one detection a detector reported.
type DetectionInput struct {
	ID       string  `json:"id"`
	Score    float64 `json:"score"`
	Detector string  `json:"detector"`
	Severity string  `json:"severity"`
	Category string  `json:"category"`
}

// SessionInput is what the session's turns so far say
// (domain.SessionFacts); Anonymous is true for a caller with no identity.
type SessionInput struct {
	Turns          int     `json:"turns"`
	Suspicious     int     `json:"suspicious"`
	Rise           float64 `json:"rise"`
	Blocks         int     `json:"blocks"`
	IdentityBlocks int     `json:"identity_blocks"`
	Exfil          int     `json:"exfil"`
	Anonymous      bool    `json:"anonymous"`
}

// PostureInput is the input of RulePosture.
type PostureInput struct {
	Assets []AssetInput `json:"assets"`
}

// AssetInput is one asset of the inventory. Properties are open: each source
// adds its own, and a rule reads them by name.
type AssetInput struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind"`
	Name       string            `json:"name"`
	Location   string            `json:"location"`
	Digest     string            `json:"digest"`
	Source     string            `json:"source"`
	Properties map[string]string `json:"properties"`
}

// ToolCallInput is the input of RuleToolCall.
type ToolCallInput struct {
	Call   CallInput        `json:"call"`
	Policy AgentPolicyInput `json:"policy"`
	// Plan is set when the session has a declared plan (or its plan could
	// not be read: then it is empty, fail closed).
	Plan  *PlanInput `json:"plan,omitempty"`
	Flow  FlowInput  `json:"flow"`
	Grant GrantInput `json:"grant"`
}

// CallInput is the call being decided.
type CallInput struct {
	Agent     string         `json:"agent"`
	Server    string         `json:"server"`
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments"`
	Protocol  string         `json:"protocol"`
}

// AgentPolicyInput is the AgentPolicy that covers the caller.
type AgentPolicyInput struct {
	Name            string          `json:"name"`
	Agents          []string        `json:"agents"`
	Allow           []ToolRuleInput `json:"allow"`
	Deny            []ToolRuleInput `json:"deny"`
	RequireApproval []ToolRuleInput `json:"require_approval"`
	DefaultAction   string          `json:"default_action"`
	AllowedPeers    []string        `json:"allowed_peers"`
	CallOrder       []OrderInput    `json:"call_order"`
}

// OrderInput is one order rule: a call matching Server and Tool (globs) may
// follow only a result of After (ADR-0096).
type OrderInput struct {
	Server string   `json:"server"`
	Tool   string   `json:"tool"`
	After  RefInput `json:"after"`
}

// RefInput names one tool; Server "*" is any server.
type RefInput struct {
	Server string `json:"server"`
	Tool   string `json:"tool"`
}

// ToolRuleInput is one tool rule; Server and Tool are globs ("*" for any).
type ToolRuleInput struct {
	Server string              `json:"server"`
	Tool   string              `json:"tool"`
	Args   map[string]ArgInput `json:"args"`
}

// ArgInput is one argument constraint.
type ArgInput struct {
	Pattern   string   `json:"pattern"`
	Enum      []string `json:"enum"`
	MaxLength int      `json:"max_length"`
	Deny      []string `json:"deny"`
	Explain   string   `json:"explain"`
}

// PlanInput is the plan declared for the session.
type PlanInput struct {
	Tools []string `json:"tools"`
}

// FlowInput is input.flow: the facts information-flow control decides on
// (ADR-0016). See FlowFacts.
type FlowInput struct {
	Mode               string   `json:"mode"`
	Match              string   `json:"match"`
	Class              string   `json:"class"`
	Untrusted          bool     `json:"untrusted"`
	Flagged            bool     `json:"flagged"` // the session read content flagged as a prompt injection
	TaintedName        bool     `json:"tainted_name"`
	TaintedArgs        []string `json:"tainted_args"`
	UnexplainedArgs    []string `json:"unexplained_args"`
	UnexplainedNumbers []string `json:"unexplained_numbers"`
	UnsourcedIDs       []string `json:"unsourced_ids"` // id-like arguments holding an identifier no content carried
	Destinations       []string `json:"destinations"`
	OffAllowlist       []string `json:"off_allowlist"`
	Saturated          bool     `json:"saturated"`
	StoreError         bool     `json:"store_error"`
	// UnknownSession: a session the guard never saw, after the agent read
	// untrusted content in another one (ADR-0044).
	UnknownSession bool `json:"unknown_session"`
	// Answered are the prerequisites of policy.call_order whose result the
	// guard saw in this session, by its own record.
	Answered []RefInput `json:"answered"`
	// Definition is how the tool's definition compares with the approved ones:
	// "" when the policy approves none, else approved, changed, unseen or
	// unlisted (ADR-0083).
	Definition string `json:"definition"`
}

// GrantInput says whether the policy requires a task grant and whether a
// live one covers the call.
type GrantInput struct {
	Required bool   `json:"required"`
	Covered  bool   `json:"covered"`
	ID       string `json:"id"`
}

// ToolCallOutput is the value of RuleToolCall.
type ToolCallOutput struct {
	Action    string     `json:"action"`
	Detection string     `json:"detection"`
	OffPlan   bool       `json:"off_plan"`
	Control   string     `json:"control"`
	Flow      FlowOutput `json:"flow"`
	Allowed   bool       `json:"allowed"`
	Reasons   []string   `json:"reasons"`
}

// FlowOutput is the flow rule's mode and hits (also in monitor mode).
type FlowOutput struct {
	Mode string   `json:"mode"`
	Hits []string `json:"hits"`
}

// AdmissionInput is the input of RuleAdmission.
type AdmissionInput struct {
	Artifact ArtifactInput `json:"artifact"`
	// Attestations are those that verified and name the artifact's digest.
	Attestations []AttestationInput `json:"attestations"`
	// Problems are the attestations that did not: each denies.
	Problems []string `json:"problems"`
	// Required are the predicate types that must be present.
	Required []string `json:"required"`
}

// ArtifactInput is the artifact being admitted.
type ArtifactInput struct {
	Digest string `json:"digest"`
	Kind   string `json:"kind"`
}

// AttestationInput is one verified attestation; Predicate is plain JSON.
type AttestationInput struct {
	PredicateType string         `json:"predicate_type"`
	Predicate     map[string]any `json:"predicate"`
}

// CIGateInput is the input of RuleCIGate.
type CIGateInput struct {
	Profile        ProfileInput   `json:"profile"`
	Target         TargetInput    `json:"target"`
	Findings       []FindingInput `json:"findings"`
	FailedScanners []string       `json:"failed_scanners"`
	// Date is the scan's day, YYYY-MM-DD in UTC: an exception applies up to
	// and including its Expires day.
	Date       string      `json:"date"`
	Exceptions []Exception `json:"exceptions"`
	// Since names the revision whose findings count as existing, when the
	// scan was started with one.
	Since string `json:"since"`
}

// TargetInput is the scanned target.
type TargetInput struct {
	Kind string `json:"kind"`
	Ref  string `json:"ref"`
}

// FindingInput is one scan finding.
type FindingInput struct {
	DetectionID string            `json:"detection_id"`
	Severity    string            `json:"severity"`
	Category    string            `json:"category"`
	Source      string            `json:"source"`
	Location    string            `json:"location"`
	Attributes  map[string]string `json:"attributes"`
	// Fingerprint and Path name the finding for exceptions, the baseline and
	// --new-since (domain.Fingerprint, domain.RelPath).
	Fingerprint string `json:"fingerprint"`
	Path        string `json:"path"`
	// Known is KnownBaseline or KnownExisting when the finding was accepted
	// before the scan; Note says why a finding with an accepted fingerprint
	// is still new (NoteFileChanged, NoteOverCount). Both are empty when
	// nothing was accepted.
	Known string `json:"known"`
	Note  string `json:"note"`
}

// RedTeamGateInput is the input of RuleRedTeamGate.
type RedTeamGateInput struct {
	Profile             ProfileInput   `json:"profile"`
	Risk                RiskInput      `json:"risk"`
	MaxProbeErrors      int            `json:"max_probe_errors"`
	Library             string         `json:"library"`
	ProbeSet            string         `json:"probe_set"`
	AcceptLibraryChange bool           `json:"accept_library_change"`
	Baseline            *BaselineInput `json:"baseline,omitempty"`
}

// RiskInput is the campaign's risk score and probe counts.
type RiskInput struct {
	Value     int `json:"value"`
	Attempted int `json:"attempted"`
	Succeeded int `json:"succeeded"`
	Errored   int `json:"errored"`
	Total     int `json:"total"`
}

// BaselineInput is the baseline report's score; a bare score names no
// library or probe set, and is then compared as given.
type BaselineInput struct {
	Value    int    `json:"value"`
	Library  string `json:"library,omitempty"`
	ProbeSet string `json:"probe_set,omitempty"`
}

// BenchGateInput is the input of RuleBenchGate: a candidate scorecard, the
// baseline it must not regress against, and the gate's limits.
type BenchGateInput struct {
	Candidate ScorecardInput   `json:"candidate"`
	Baseline  *ScorecardInput  `json:"baseline,omitempty"`
	Limits    BenchLimitsInput `json:"limits"`
}

// ScorecardInput is a scorecard as the gate reads it, by detection id.
type ScorecardInput struct {
	Detector   string                         `json:"detector"`
	Version    string                         `json:"version"`
	Suite      string                         `json:"suite"`
	Samples    int                            `json:"samples"`
	Errors     int                            `json:"errors"`
	ErrorRate  float64                        `json:"error_rate"`
	P95Ms      float64                        `json:"p95_ms"`
	Detections map[string]DetectionScoreInput `json:"detections"`
}

// DetectionScoreInput is one id's quality on the suite.
type DetectionScoreInput struct {
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
	FPR       float64 `json:"fpr"`
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	FN        int     `json:"fn"`
	TN        int     `json:"tn"`
}

// BenchLimitsInput are BenchLimits; a zero limit takes the rule's default.
type BenchLimitsInput struct {
	MaxF1Drop    float64                     `json:"max_f1_drop"`
	MaxFPRRise   float64                     `json:"max_fpr_rise"`
	P95BudgetMs  float64                     `json:"p95_budget_ms"`
	MaxErrorRate float64                     `json:"max_error_rate"`
	Targets      map[string]BenchTargetInput `json:"targets"`
}

// BenchTargetInput is BenchTarget; a zero target is not checked.
type BenchTargetInput struct {
	MinF1     float64 `json:"min_f1"`
	MinRecall float64 `json:"min_recall"`
	MaxFPR    float64 `json:"max_fpr"`
}

// ProfileInput is the SecurityProfile as the gates read it.
type ProfileInput struct {
	Name              string               `json:"name"`
	DefaultAction     string               `json:"default_action"`
	FailureMode       string               `json:"failure_mode"`
	Rules             map[string]RuleInput `json:"rules"`
	FailOn            string               `json:"fail_on"`
	MaxRiskScore      int                  `json:"max_risk_score"`
	MaxRiskRegression int                  `json:"max_risk_regression"`
	AllowedTopics     []string             `json:"allowed_topics"`
	BlockedTopics     []string             `json:"blocked_topics"`
}

// RuleInput is one detection rule of the profile.
type RuleInput struct {
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"`
	// ActionSet is false when Action is the profile's default action.
	ActionSet    bool    `json:"action_set"`
	Threshold    float64 `json:"threshold"`
	MinDetectors int     `json:"min_detectors"`
	// Severity is what the file gate counts the id's findings at; empty
	// leaves the severity they carry.
	Severity string `json:"severity"`
}

func newRuntimeProfileInput(p domain.Profile, d domain.Direction) RuntimeProfileInput {
	rules := make(map[string]RuntimeRuleInput, len(p.Detections))
	for id, r := range p.Detections {
		rules[string(id)] = RuntimeRuleInput{Enabled: r.Enabled, Action: r.Action.String(), Threshold: r.Threshold, MinDetectors: max(r.MinDetectors, 1)}
	}
	return RuntimeProfileInput{Name: p.Name, DefaultAction: p.DefaultAction.String(), FailureMode: string(p.FailureMode(d)), Rules: rules,
		FailOn: p.FailOn.String(), MaxRiskScore: p.MaxRiskScore, MaxRiskRegression: p.MaxRiskRegression,
		AllowedTopics: p.AllowedTopics, BlockedTopics: p.BlockedTopics}
}

// asMap is in as the map the PolicyDecider port takes, what inputMap(in)
// gives without its JSON round trip, whose cost every inspection would pay.
// A nil list or map is an empty one: the rule never sees null.
// TestInputAsMapMatchesItsType fails when a field is left out.
func (in RuntimeInput) asMap() map[string]any {
	rules := make(map[string]any, len(in.Profile.Rules))
	for id, r := range in.Profile.Rules {
		rules[id] = map[string]any{"enabled": r.Enabled, "action": r.Action, "threshold": r.Threshold, "min_detectors": r.MinDetectors}
	}
	dets := make([]any, len(in.Detections))
	for i, d := range in.Detections {
		dets[i] = map[string]any{"id": d.ID, "score": d.Score, "detector": d.Detector, "severity": d.Severity, "category": d.Category}
	}
	p, c := in.Profile, in.Content
	m := map[string]any{
		"profile": map[string]any{"name": p.Name, "default_action": p.DefaultAction, "failure_mode": p.FailureMode, "rules": rules,
			"fail_on": p.FailOn, "max_risk_score": p.MaxRiskScore, "max_risk_regression": p.MaxRiskRegression,
			"allowed_topics": stringsToAny(p.AllowedTopics), "blocked_topics": stringsToAny(p.BlockedTopics)},
		"content": map[string]any{"direction": c.Direction, "protocol": c.Protocol, "attributes": openMap(c.Attributes),
			"bytes": c.Bytes, "window_bytes": c.WindowBytes},
		"detections":       dets,
		"failed_detectors": stringsToAny(in.FailedDetectors),
	}
	if s := in.Session; s != nil {
		m["session"] = map[string]any{"turns": s.Turns, "suspicious": s.Suspicious, "rise": s.Rise, "blocks": s.Blocks,
			"identity_blocks": s.IdentityBlocks, "exfil": s.Exfil, "anonymous": s.Anonymous}
	}
	return m
}

func newPostureInput(assets []domain.Asset) PostureInput {
	in := PostureInput{Assets: make([]AssetInput, len(assets))}
	for i, a := range assets {
		in.Assets[i] = AssetInput{ID: a.ID, Kind: string(a.Kind), Name: a.Name, Location: a.Location, Digest: a.Digest, Source: a.Source, Properties: a.Properties}
	}
	return in
}

// asMap is in as the map the PolicyDecider port takes. It is not inputMap:
// JSON replaces the bytes of an asset id that are not UTF-8 (a file name can
// hold them), and a violation would no longer name its asset. A nil list or
// map is an empty one. TestInputAsMapMatchesItsType fails when a field is
// left out.
func (in PostureInput) asMap() map[string]any {
	assets := make([]any, len(in.Assets))
	for i, a := range in.Assets {
		assets[i] = map[string]any{"id": a.ID, "kind": a.Kind, "name": a.Name, "location": a.Location,
			"digest": a.Digest, "source": a.Source, "properties": openMap(a.Properties)}
	}
	return map[string]any{"assets": assets}
}

// openMap converts the open string map of an input; it never returns nil.
func openMap(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func newProfileInput(p domain.Profile, d domain.Direction) ProfileInput {
	rules := make(map[string]RuleInput, len(p.Detections))
	for id, r := range p.Detections {
		in := RuleInput{Enabled: r.Enabled, Action: r.Action.String(), ActionSet: r.ActionSet, Threshold: r.Threshold, MinDetectors: max(r.MinDetectors, 1)}
		if r.Severity != domain.SeverityUnknown {
			in.Severity = r.Severity.String()
		}
		rules[string(id)] = in
	}
	return ProfileInput{Name: p.Name, DefaultAction: p.DefaultAction.String(), FailureMode: string(p.FailureMode(d)), Rules: rules,
		FailOn: p.FailOn.String(), MaxRiskScore: p.MaxRiskScore, MaxRiskRegression: p.MaxRiskRegression,
		AllowedTopics: list(p.AllowedTopics), BlockedTopics: list(p.BlockedTopics)}
}

// list returns s, or an empty list for nil: the rule never sees null.
func list(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func newCallInput(c domain.ToolCall) CallInput {
	args := map[string]any{}
	for k, v := range c.Arguments {
		args[k] = v
	}
	return CallInput{Agent: c.Agent, Server: c.Server, Tool: c.Tool, Arguments: args, Protocol: string(c.Protocol)}
}

func newToolRules(rs []domain.ToolRule) []ToolRuleInput {
	out := make([]ToolRuleInput, 0, len(rs))
	for _, r := range rs {
		args := map[string]ArgInput{}
		for name, c := range r.Args {
			args[name] = ArgInput{Pattern: c.Pattern, Enum: list(c.Enum), MaxLength: c.MaxLength, Deny: list(c.Deny), Explain: c.Explain}
		}
		out = append(out, ToolRuleInput{Server: orStar(r.Server), Tool: orStar(r.Tool), Args: args})
	}
	return out
}

func newAgentPolicyInput(ap domain.AgentPolicy) AgentPolicyInput {
	return AgentPolicyInput{Name: ap.Name, Agents: list(ap.Agents), Allow: newToolRules(ap.Allow), Deny: newToolRules(ap.Deny),
		RequireApproval: newToolRules(ap.RequireApproval), DefaultAction: ap.DefaultAction.String(), AllowedPeers: list(ap.AllowedPeers),
		CallOrder: newOrderRules(ap.CallOrder)}
}

func newOrderRules(rules []domain.OrderRule) []OrderInput {
	out := make([]OrderInput, len(rules))
	for i, r := range rules {
		out[i] = OrderInput{Server: orStar(r.Server), Tool: orStar(r.Tool), After: RefInput(r.After)}
	}
	return out
}

func newRefs(refs []domain.ToolRef) []RefInput {
	out := make([]RefInput, len(refs))
	for i, r := range refs {
		out[i] = RefInput(r)
	}
	return out
}

func newFlowInput(mode string, f FlowFacts) FlowInput {
	return FlowInput{Mode: mode, Match: f.Match, Class: string(f.Class), Untrusted: f.Untrusted, Flagged: f.Flagged, TaintedName: f.TaintedName,
		TaintedArgs: list(f.TaintedArgs), UnexplainedArgs: list(f.UnexplainedArgs), UnexplainedNumbers: list(f.UnexplainedNumbers),
		UnsourcedIDs: list(f.UnsourcedIDs),
		Destinations: list(f.Destinations), OffAllowlist: list(f.OffAllowlist), Saturated: f.Saturated, StoreError: f.StoreError,
		UnknownSession: f.UnknownSession, Answered: newRefs(f.Answered), Definition: f.Definition}
}

// inputMap converts a typed rule input into the map the PolicyDecider port
// takes (the form OPA converts any Go value into anyway). Numbers stay
// json.Number, so a long numeric argument keeps every digit.
func inputMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("policy input: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("policy input: %w", err)
	}
	return m, nil
}

// decideTyped asks policy for rule's decision on a typed input, converted
// with inputMap (admission, the CI, red-team and Bench gates).
func decideTyped(ctx context.Context, policy ports.PolicyDecider, rule string, in any) (domain.Decision, error) {
	input, err := inputMap(in)
	if err != nil {
		return domain.Decision{}, err
	}
	return policy.Decide(ctx, rule, input)
}
