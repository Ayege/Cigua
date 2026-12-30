package activity

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ayege/cigua/core/domain"
)

// Explanation is a decision or finding record in plain sentences: what
// happened, then why. It names arguments, destinations and headers, never
// their values: records hold digests, not content (ADR-0029).
type Explanation struct {
	Outcome string   // "Held for approval by information-flow control (flow mode approve)."
	Why     []string // the facts behind it, the deciding ones first
}

// Lines returns the outcome followed by the reasons.
func (e Explanation) Lines() []string {
	if e.Outcome == "" {
		return e.Why
	}
	return append([]string{e.Outcome}, e.Why...)
}

// Explain turns one record into an Explanation. rec is a decision as
// Decision renders it (also after a JSON round trip), or a record's
// registry columns (strings; multi-valued fields joined with ";"). The
// sentences follow the rules that decide: the flow rule in
// policies/rego/cigua/flow.rego, the session origins of core/domain and the
// provenance labels of ADR-0016. The console, the CLI and the Scan API's
// explain export all say the same thing because they all call this.
func Explain(rec map[string]any) Explanation {
	r := record(rec)
	e := Explanation{Outcome: r.outcome()}
	hits := r.list("flow_hits")
	e.Why = append(e.Why, r.failClosed()...)
	e.Why = append(e.Why, r.hitSentences(hits)...)
	e.Why = append(e.Why, r.reasonSentences(hits)...)
	if len(hits) == 0 {
		e.Why = append(e.Why, r.flowContext()...)
	}
	e.Why = append(e.Why, r.sessionContext()...)
	e.Why = append(e.Why, r.callContext()...)
	e.Why = append(e.Why, r.detectionContext()...)
	return e
}

// ReasonSentences splits the reasons a guard joined with "; " (an
// approval's reason) into one line each, unchanged.
func ReasonSentences(joined string) []string {
	var out []string
	for _, p := range strings.Split(joined, "; ") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// record reads a rendered decision or a record's columns.
type record map[string]any

func (r record) str(k string) string {
	switch v := r[k].(type) {
	case string:
		return v
	case fmt.Stringer:
		return v.String()
	}
	return ""
}

func (r record) flag(k string) bool {
	switch v := r[k].(type) {
	case bool:
		return v
	case string:
		return v == "true"
	}
	return false
}

// columnNames map Decision's keys to the registry's column names, so a
// record's columns explain as well as the rendered decision. A finding's
// detection column is its own id, not a decision's list.
var columnNames = map[string]string{
	"flow_hits": "flow_hit", "tainted_args": "tainted_arg", "unexplained_args": "unexplained_arg", "unsourced_ids": "unsourced_id",
	"destinations": "destination", "detections": "detection",
}

func (r record) list(k string) []string {
	if _, ok := r[k]; !ok {
		if c, ok := columnNames[k]; ok && (k != "detections" || r["kind"] != nil) {
			k = c
		}
	}
	switch v := r[k].(type) {
	case []string:
		return v
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		var out []string
		for _, p := range strings.Split(v, ";") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	return nil
}

// actionPhrases name each action as an outcome.
var actionPhrases = map[string]string{
	allow: "Allowed", domain.ActionFlag.String(): "Flagged", domain.ActionRedact.String(): "Redacted",
	domain.ActionRequireApproval.String(): "Held for approval", domain.ActionBlock.String(): "Blocked",
}

// allow is the allow action as records spell it.
var allow = domain.ActionAllow.String()

// controlPhrases name the control that decided (ADR-0018).
var controlPhrases = map[string]string{
	domain.ControlFlow: "information-flow control", domain.ControlPolicy: "the AgentPolicy",
	domain.ControlApproval: "an approver", domain.ControlDetector: "detectors",
}

// stateOutcomes describe state changes; the actor, when known, is added.
var stateOutcomes = map[string]string{
	string(domain.KindApprovalRequested):   "A person's approval was requested for this call",
	string(domain.KindApprovalUsed):        "The approved call ran, using its single-use approval",
	string(domain.KindGrantCreated):        "A task grant was created",
	string(domain.KindGrantUsed):           "The call ran under a task grant",
	string(domain.KindPlanSubmitted):       "A plan was submitted for this session",
	string(domain.KindQuarantined):         "The agent was quarantined: its tool calls are blocked on every guard",
	string(domain.KindReleased):            "The agent was released from quarantine",
	string(domain.KindQuarantineEnded):     "One quarantine of the agent ended, but another still holds it: the agent is still blocked",
	string(domain.KindPlaybookRun):         "A response playbook acted on the agent",
	string(domain.KindPlaybookDryRun):      "A response playbook would have acted on the agent (dry run: nothing changed)",
	string(domain.KindPlaybookLimited):     "A response playbook was triggered past its rate limit and did nothing",
	string(domain.KindSuppressionCreated):  "An alert suppression was created",
	string(domain.KindSuppressionRemoved):  "An alert suppression was removed",
	string(domain.KindAlertFired):          "An alert rule fired",
	string(domain.KindAlertDelivered):      "An alert was delivered",
	string(domain.KindAlertDeliveryFailed): "An alert could not be delivered",
	string(domain.KindScanFailed):          "A requested scan did not complete: a scanner failed or none handles the artifact, so it is not known to be clean",
}

func (r record) outcome() string {
	kind, action, actor := r.str("kind"), r.str("action"), r.str("actor")
	by := ""
	if actor != "" {
		by = " by " + actor
	}
	if person := r.str("decided_by"); person != "" {
		by = " by " + person
		if actor != "" && actor != person {
			by += ", through " + actor
		}
	}
	switch kind {
	case string(domain.KindApprovalDecided):
		verb := "denied"
		if action == allow {
			verb = "approved"
		}
		return "An approver " + verb + " the call" + by + "."
	case string(domain.KindShadowDisagreement):
		d := r.str("detector")
		if d == "" {
			d = "a shadow detector"
		}
		s := "Shadow detector " + d + " would have decided " + action
		if live := r.str("live_action"); live != "" {
			s += "; the live decision was " + live
		}
		return s + ". A shadow never changes a verdict (ADR-0035)."
	case string(domain.KindA2ADelegated):
		return "Allowed: the AgentPolicy " + r.str("a2a_delegated_by") + " of another agent identity lists this agent as a delegate of its A2A contexts and tasks."
	case string(domain.KindBenchRegression):
		d := r.str("detector")
		if d == "" {
			d = "a detector"
		}
		return "A scheduled Bench run of " + d + " failed its gate against the baseline scorecard."
	}
	if s, ok := stateOutcomes[kind]; ok {
		return s + by + "."
	}
	phrase, ok := actionPhrases[action]
	if !ok {
		return ""
	}
	if action == allow && r.str("flow_mode") == domain.FlowMonitor && len(r.list("flow_hits")) > 0 {
		return "Allowed: flow control is in monitor mode, so what it found below did not decide."
	}
	if d := r.str("detection"); d != "" && kind == "" {
		return phrase + ": detection " + d + " fired."
	}
	c := controlPhrases[r.str("control")]
	if c == "" || action == allow && r.str("control") == domain.ControlDetector {
		return phrase + "."
	}
	if r.str("control") == domain.ControlApproval && action == domain.ActionRequireApproval.String() {
		c = "the AgentPolicy" // a rule of it that asks for a person
	}
	if r.str("control") == domain.ControlFlow {
		if m := r.str("flow_mode"); m != "" {
			c += " (flow mode " + m + ")"
		}
	}
	return phrase + " by " + c + "."
}

// failClosed explains a flow state the guard could not trust.
func (r record) failClosed() []string {
	var out []string
	switch pe := r.str("provenance_error"); pe {
	case "":
	case "lookup":
		out = append(out, "The flow state could not be read, so the call was assessed as untrusted, tainted and unexplained (fail closed).")
	case "record":
		out = append(out, "The content's values could not be recorded, so it was blocked (fail closed): a later tool call could not be traced back to it.")
	default:
		out = append(out, "The flow state failed ("+pe+"); the guard failed closed.")
	}
	if r.flag("flow_saturated") {
		out = append(out, "The session's flow state reached its bound, so every argument counted as tainted (fail closed).")
	}
	return out
}

// A name may hold spaces; the tool is named as server/tool.
var argHit = regexp.MustCompile(`(?s)^argument (.+?) of (\S*/\S+) (.*)$`)

// hitSentences rewrites the flow rule's hits as sentences.
func (r record) hitSentences(hits []string) []string {
	var out []string
	for _, h := range hits {
		switch {
		case strings.HasPrefix(h, "flow state for ") && r.str("provenance_error") != "":
			continue // said by failClosed
		case strings.HasPrefix(h, "unknown_session: "):
			h = "call to " + strings.TrimPrefix(h, "unknown_session: ")
		case strings.HasPrefix(h, "flagged_session: "):
			h = "call to " + strings.TrimPrefix(h, "flagged_session: ")
		default:
			if m := argHit.FindStringSubmatch(h); m != nil {
				h = fmt.Sprintf("argument %s of %s %s", boundedQuote(m[1]), m[2], m[3])
			}
		}
		out = append(out, sentence(h))
	}
	return out
}

// reasonSentences keeps the reasons that are not flow hits (said above).
func (r record) reasonSentences(hits []string) []string {
	said := map[string]bool{}
	for _, h := range hits {
		said["flow control: "+h] = true
	}
	var out []string
	for _, x := range r.list("reasons") {
		if !said[x] {
			out = append(out, sentence(x))
		}
	}
	return out
}

// flowContext explains flow facts that did not decide: the tool's class is
// not checked, or the session had read nothing untrusted.
func (r record) flowContext() []string {
	class := r.str("class")
	unchecked := ""
	if class != "" && class != string(domain.ClassPrivileged) && class != string(domain.ClassEgress) {
		unchecked = "; flow control checks only privileged and egress tools, and this one is " + class
	}
	var out []string
	if r.flag("tainted_name") {
		out = append(out, "The tool's name appears in untrusted content"+unchecked+".")
	}
	if a := r.list("tainted_args"); len(a) > 0 {
		out = append(out, plural(len(a), "Argument ", "Arguments ")+quoted(a)+" carry values seen in untrusted content"+unchecked+".")
	}
	if a := r.list("unexplained_args"); len(a) > 0 && r.str("flow_match") == domain.FlowMatchExplained {
		out = append(out, plural(len(a), "Argument ", "Arguments ")+quoted(a)+" have values no user input, trusted instruction or policy constant explains"+unchecked+".")
	}
	if a := r.list("unsourced_ids"); len(a) > 0 && r.str("flow_match") != domain.FlowMatchExplained {
		out = append(out, plural(len(a), "Argument ", "Arguments ")+quoted(a)+plural(len(a), " holds", " hold")+" an identifier or address no content the session read carries"+unchecked+".")
	}
	if d := r.list("off_allowlist"); len(d) > 0 {
		s := "Destinations outside the egress allowlist: " + strings.Join(d, ", ")
		if class != "" && class != string(domain.ClassEgress) {
			s += "; the allowlist applies to egress tools only"
		}
		out = append(out, s+".")
	}
	if r.str("kind") == string(domain.KindToolCall) && r.flag("untrusted") {
		out = append(out, "This session had read untrusted content (tool results, retrieved text, files, other agents or extracted media).")
	}
	if r.flag("unknown_session") {
		out = append(out, "The session is new to the guard, and this agent read untrusted content in another session.")
	}
	return out
}

// sessionOrigins say where a session id came from (core/domain/sessionid.go).
var sessionOrigins = map[string]string{
	string(domain.SessionFromClaim):      "The session id came from a signed session claim.",
	string(domain.SessionFromGateway):    "The session id came from the gateway (a session it verified).",
	string(domain.SessionFromKey):        "The session id came from the Scan API key's task binding.",
	string(domain.SessionFromConnection): "The session id stands for one downstream connection of the gateway; a new connection is a new session.",
	string(domain.SessionFromClient):     "The session id was chosen by the client (sessionSource: client); it is not authenticated.",
	string(domain.SessionClientIgnored):  "The client named a session id the agent's policy does not accept, so the request has no session id.",
	string(domain.SessionUnsigned):       "The policy expects a signed session claim and the request carried none, so the request has no session id.",
}

// parentOrigins say whether a named parent session counted.
var parentOrigins = map[string]string{
	string(domain.SessionFromClaim):     "The parent session came from the signed claim.",
	string(domain.SessionFromClient):    "The parent session was named by the client (sessionSource: client).",
	string(domain.ParentSeen):           "The parent session named by the client counted: this identity was recorded in it.",
	string(domain.SessionUnsigned):      "The parent session was ignored: the policy expects it in a signed claim.",
	string(domain.SessionClientIgnored): "The parent session was ignored: the policy does not accept client-named sessions.",
	string(domain.ParentUnseen):         "The parent session was ignored: this identity was never recorded in it.",
}

func (r record) sessionContext() []string {
	var out []string
	said := slices.ContainsFunc(r.list("reasons"), func(x string) bool { return strings.HasPrefix(x, "the call carries no session id") })
	if r.flag("no_session") && !said {
		out = append(out, "The call carried no session id, so its flow state is shared by every task of this agent.")
	}
	if s, ok := sessionOrigins[r.str("session_source")]; ok {
		out = append(out, s)
	}
	if s, ok := parentOrigins[r.str("parent_source")]; ok {
		out = append(out, s)
	}
	// The parent a call named and the root session of a signed claim:
	// their ids are client-supplied, so quoted and bounded. The
	// recorded event keeps no more of the chain than these.
	if ps := r.str("parent_session"); ps != "" {
		line := "Parent: session " + boundedQuote(ps)
		if pa := r.str("parent_agent"); pa != "" {
			line += " of agent " + boundedQuote(pa)
		}
		out = append(out, line+".")
	}
	if rs := r.str("root_session"); rs != "" {
		out = append(out, "Root session of the chain: "+boundedQuote(rs)+".")
	}
	if in := r.list("untrusted_inputs"); len(in) > 0 {
		names := make([]string, 0, len(in))
		for _, h := range in {
			n, _, _ := strings.Cut(h, "=")
			names = append(names, n)
		}
		out = append(out, "Ignored "+plural(len(names), "a header", "headers")+" that no authenticated gateway set: "+strings.Join(names, ", ")+".")
	}
	return out
}

// provenanceLabels explain an inspection's recorded label (the values of
// core/domain/flow.go). Only the core names the label type, so an adapter
// reads the recorded strings (ADR-0016).
var provenanceLabels = map[string]string{
	"unknown":   "Part of the content's text has no known author: a prompt injection in it counts as one in untrusted content.",
	"untrusted": "The content was labeled untrusted (a tool result, retrieved text, a file, another agent or extracted media): its values taint later tool calls in this session.",
	"user":      "The content was labeled user input: its values explain later tool calls.",
	"trusted":   "The content was labeled trusted (system prompt or operator configuration).",
	"model":     "The content was labeled model output, which never explains a value.",
}

func (r record) callContext() []string {
	var out []string
	if s, ok := provenanceLabels[r.str("provenance")]; ok {
		out = append(out, s)
	}
	if r.flag("off_plan") {
		out = append(out, "The call is outside the plan declared for this session.")
	}
	if g := r.str("grant"); g != "" {
		out = append(out, "It ran under task grant "+g+".")
	}
	if a := r.str("approval"); a != "" && r.str("kind") == string(domain.KindToolCall) {
		out = append(out, "Approval "+a+" applies to it.")
	}
	return out
}

// coverageNotes say how far a detection result can be trusted (ADR-0018).
var coverageNotes = map[string]string{
	"below-target": "The detector behind it is below its quality target, so weigh the result with that in mind (ADR-0018).",
	"unmeasured":   "The detector behind it has no Bench scorecard for this version (not measured).",
	"not-covered":  "No measured detector covers this detection.",
}

func (r record) detectionContext() []string {
	var out []string
	if ids := r.list("detections"); len(ids) > 0 && r.str("kind") != string(domain.KindShadowDisagreement) {
		out = append(out, plural(len(ids), "Detection ", "Detections ")+strings.Join(ids, ", ")+" fired.")
	}
	if c := r.str("category"); c != "" && r.str("detection") != "" {
		out = append(out, "Category: "+strings.ReplaceAll(c, "_", " ")+".")
	}
	if s, ok := coverageNotes[r.str("coverage")]; ok {
		out = append(out, s)
	}
	return out
}

// printable spells out the control characters of s, bidirectional overrides
// included: a reason may quote a name from the traffic.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			q := fmt.Sprintf("%+q", string(r))
			b.WriteString(q[1 : len(q)-1])
		}
	}
	return b.String()
}

// sentence starts s with a capital letter and ends it with a full stop.
func sentence(s string) string {
	s = printable(strings.TrimSpace(s))
	if s == "" {
		return s
	}
	c, n := utf8.DecodeRuneInString(s)
	s = string(unicode.ToUpper(c)) + s[n:]
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

func quoted(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = fmt.Sprintf("%q", x)
	}
	return strings.Join(q, ", ")
}

// maxNameRunes bounds a client-supplied id printed in an explanation (a
// session id may be 1024 bytes).
const maxNameRunes = 80

// boundedQuote quotes s as the presenter quotes other names (%q, which
// escapes control characters and bidirectional overrides) after cutting it
// to maxNameRunes, and says it did.
func boundedQuote(s string) string {
	cut := ""
	if utf8.RuneCountInString(s) > maxNameRunes {
		s, cut = string([]rune(s)[:maxNameRunes]), " (cut)"
	}
	return fmt.Sprintf("%q", s) + cut
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// renderExplain writes each decision as a header line (time, kind, action,
// agent, tool, id) and its explanation indented below.
func renderExplain(recs []domain.DecisionEvent) []byte {
	var b strings.Builder
	for _, e := range recs {
		head := []string{e.Time.UTC().Format(time.RFC3339), string(e.Kind), e.Action.String()}
		if e.Agent != "" {
			head = append(head, e.Agent)
		}
		if e.Tool != "" {
			head = append(head, strings.TrimPrefix(e.Server+"/"+e.Tool, "/"))
		}
		head = append(head, e.ID)
		b.WriteString(strings.Join(head, "  ") + "\n")
		for _, l := range Explain(Decision(e)).Lines() {
			b.WriteString("  " + l + "\n")
		}
	}
	return []byte(b.String())
}
