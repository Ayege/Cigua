package activity

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ayege/cigua/core/domain"
)

// HoldView is why an approval's call is held, in words, for the person who
// decides it (ADR-0016 amendment 13): the console's card and confirm page
// and the Scan API say it from here. Every string in it may hold text an
// attacker chose, so names are quoted, cut and free of control characters;
// no argument value and no content is in it.
type HoldView struct {
	// Recorded is false for an approval that kept no detail: only Why is set,
	// from its reason.
	Recorded bool           `json:"recorded"`
	Outcome  string         `json:"outcome,omitempty"`
	Why      []string       `json:"why"`
	Args     []HoldArgument `json:"arguments,omitempty"`
	ToolName []string       `json:"tool_name_sources,omitempty"`
	Flagged  []string       `json:"flagged_by,omitempty"`
	Rule     string         `json:"rule,omitempty"`
	Effect   string         `json:"effect,omitempty"`
	Cut      bool           `json:"cut,omitempty"`
}

// HoldArgument is one affected argument and where its value was seen.
type HoldArgument struct {
	Name    string   `json:"name"`
	Sources []string `json:"sources,omitempty"`
	// NoSource says why Sources is empty, from the facts of the decision.
	NoSource string `json:"no_source,omitempty"`
}

// NoHoldDetail stands for what an approval did not keep.
const NoHoldDetail = "No detail recorded."

// maxHoldLine bounds one line of an explanation.
const maxHoldLine = 400

// Hold explains an approval's call.
func Hold(a domain.Approval) HoldView {
	h := a.Held
	if h == nil || h.Event.Kind == "" {
		v := HoldView{Why: []string{}}
		for _, l := range ReasonSentences(a.Reason) {
			v.Why = append(v.Why, holdLine(a, l))
		}
		return v
	}
	ex := Explain(Decision(h.Event))
	v := HoldView{Recorded: true, Outcome: holdLine(a, ex.Outcome), Why: []string{}, Rule: holdRule(h.Event),
		Effect: holdEffect(h.Event.ToolClass), Cut: h.Cut}
	for _, l := range ex.Why {
		v.Why = append(v.Why, holdLine(a, l))
	}
	for _, x := range h.Arguments {
		arg := HoldArgument{Name: boundedQuote(x.Name)}
		for _, s := range x.Sources {
			if s.Kind == domain.SourceWritten {
				arg.Sources = append(arg.Sources, writtenWords(s)...)
			} else {
				arg.Sources = append(arg.Sources, sourceWords(s))
			}
		}
		if len(x.Sources) == 0 {
			arg.NoSource = noSourceWords(h.Event, x.Name)
		}
		v.Args = append(v.Args, arg)
	}
	for _, s := range h.ToolName {
		v.ToolName = append(v.ToolName, sourceWords(s))
	}
	for _, s := range h.Flagged {
		v.Flagged = append(v.Flagged, markWords(s))
	}
	return v
}

// holdLine is one sentence of the guard's own, which may quote names from the
// traffic: masked values taken out, control characters (bidirectional
// overrides included) spelled out, and cut.
func holdLine(a domain.Approval, s string) string {
	s = a.ShownText(s)
	if utf8.RuneCountInString(s) > maxHoldLine {
		s = string([]rune(s)[:maxHoldLine]) + " (cut)"
	}
	return printable(s)
}

// holdRule says which control held the call.
func holdRule(e domain.DecisionEvent) string {
	switch e.Control {
	case domain.ControlFlow:
		s := "Information-flow control"
		if e.FlowMode != "" {
			s += ", flow mode " + holdName(e.FlowMode)
		}
		match := e.FlowMatch
		if match == "" {
			match = domain.FlowMatchTaint
		}
		return s + ", " + holdName(match) + " matching."
	case domain.ControlDetector:
		return "A detector's finding on the call."
	}
	return "The AgentPolicy, not a flow rule."
}

func holdName(s string) string {
	q := boundedQuote(s)
	return strings.Trim(q, `"`)
}

// holdEffect says what kind of thing approving lets happen, from the tool's
// class and nothing else.
func holdEffect(c domain.ToolClassName) string {
	switch c {
	case domain.ClassPrivileged:
		return "Privileged tool (the class for money, identity, deletion and code execution, and for a tool no class names): approving lets this one call run."
	case domain.ClassEgress:
		return "Egress tool: approving lets this one call send its arguments out."
	case domain.ClassWrite:
		return "Write tool: approving lets this one call change data."
	case domain.ClassRead:
		return "Read tool: approving lets this one call read data."
	}
	return "The tool's class was not recorded: approving lets this one call run."
}

// seenWords are when and where a source was first seen.
func seenWords(s domain.ContentSource) string {
	var out []string
	if s.CallID != "" {
		out = append(out, "call id "+boundedQuote(s.CallID))
	} else if s.RequestID != "" {
		out = append(out, "request "+boundedQuote(s.RequestID))
	}
	if !s.Time.IsZero() {
		when := "first seen "
		if s.Kind == domain.SourceWritten {
			when = "at "
		}
		out = append(out, when+s.Time.UTC().Format(time.DateTime)+" UTC")
	}
	if s.Order > 0 {
		out = append(out, fmt.Sprintf("source %d of this session", s.Order))
	}
	return strings.Join(out, ", ")
}

// contentWords name a source's content.
func contentWords(s domain.ContentSource) string {
	var w string
	switch s.Kind {
	case domain.SourceToolResult:
		w = "a result of a tool the traffic does not name"
		if s.Tool != "" {
			w = "a result of tool " + boundedQuote(s.Tool)
		}
	case domain.SourceFile:
		w = "text read from a file or media part"
		if s.Part != "" && utf8.RuneCountInString(s.Part) < 20 {
			w = "text read from a " + holdName(s.Part) + " part"
		}
	case domain.SourceAgentMessage:
		w = "a message from another agent"
	case domain.SourceToolDefinition:
		w = "a tool definition"
	default:
		w = "content the request marked untrusted or of unknown author"
	}
	if s.Server != "" {
		w += " on server " + boundedQuote(s.Server)
	}
	return w
}

func sourceWords(s domain.ContentSource) string {
	return joinSeen(upperFirstWord(contentWords(s)), s)
}

// writtenWords say which earlier call was to write what an argument names, and
// where that call's values came from. The call may not have run.
func writtenWords(s domain.ContentSource) []string {
	tool := "a tool the traffic does not name"
	if s.Tool != "" {
		tool = "tool " + boundedQuote(s.Tool)
	}
	if s.Server != "" {
		tool += " on server " + boundedQuote(s.Server)
	}
	out := []string{joinSeen("An earlier call of "+tool+" was to write what this names", s)}
	for _, o := range s.From {
		out = append(out, joinSeen("That call's values came from "+contentWords(o), o))
	}
	if len(s.From) == 0 {
		out = append(out, "No source was recorded for what that call wrote.")
	}
	return out
}

// noSourceWords say why an affected argument names no source.
func noSourceWords(e domain.DecisionEvent, name string) string {
	const none = "No source was recorded"
	const unseen = none + ": no untrusted content the guard saw carries this value as it matches values. It is held "
	switch {
	case e.ProvenanceError != "":
		return none + ": the flow state could not be read, so every argument counts as untrusted."
	case e.FlowSaturated:
		return none + ": this session's flow state is full, so every argument counts as untrusted."
	case slices.Contains(e.TaintedArgs, name):
		return none + ", though untrusted content carries this value."
	case slices.Contains(e.UnsourcedIDs, name), e.FlowMatch == domain.FlowMatchExplained && slices.Contains(e.UnexplainedArgs, name):
		return unseen + "because nothing the user or a trusted instruction said explains it."
	case len(e.OffAllowlist) > 0:
		return unseen + "for where it sends data, outside the egress allow list."
	}
	return none + "."
}

// markWords say which finding marked the session, and on what.
func markWords(s domain.ContentSource) string {
	w := holdName(string(s.Finding))
	if s.Detector != "" {
		w += " (detector " + boundedQuote(s.Detector) + ")"
	}
	return joinSeen(w+" flagged content of "+contentWords(s), s)
}

func joinSeen(w string, s domain.ContentSource) string {
	if seen := seenWords(s); seen != "" {
		w += "; " + seen
	}
	return w + "."
}

func upperFirstWord(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[n:]
}
