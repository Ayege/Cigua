package domain

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// Where untrusted content came from, so a person deciding a held call can be
// told (ADR-0016 amendment 13). These are identifiers only, never content
// (ADR-0029), and no decision reads them.

// Source kinds.
const (
	SourceToolResult     = "tool_result"
	SourceFile           = "file" // text read from an image, audio, a document or a file
	SourceAgentMessage   = "agent_message"
	SourceToolDefinition = "tool_definition"
	SourceContent        = "content" // content the request marked, or of unknown author
	// SourceWritten is an earlier call that named the location as one it
	// writes, from values flow control counted as untrusted (ADR-0016
	// amendment 5). Tool, Server and RequestID are that call's, From where
	// its values came from.
	SourceWritten = "written"
)

// Bounds of the source record.
const (
	// MaxSources bounds the sources kept per session and label. Values of
	// later content are still tracked; their source is not.
	MaxSources = 64
	// MaxSourceName bounds a tool name and a call id.
	MaxSourceName = 128
)

// ContentSource identifies one piece of content a session read.
type ContentSource struct {
	Kind string `json:"kind"`
	// Tool is the tool whose result it was, and Server its server, when the
	// traffic names them; CallID the id of the call the result answers.
	Tool   string `json:"tool,omitempty"`
	Server string `json:"server,omitempty"`
	CallID string `json:"call_id,omitempty"`
	// Part is the kind of part the text was read from (image, document).
	Part string `json:"part,omitempty"`
	// RequestID is the request the guard first saw the content in.
	RequestID string `json:"request_id,omitempty"`
	// Time is when the guard first saw it, and Order its place among the
	// sources of the session under its label, from 1 (set by the store).
	Time  time.Time `json:"time"`
	Order int       `json:"order,omitempty"`
	// Finding is the detection that marked the session (ADR-0088), and
	// Detector who reported it. Empty for content no detector flagged.
	Finding  DetectionID `json:"finding,omitempty"`
	Detector string      `json:"detector,omitempty"`
	// From is set for SourceWritten only. Its entries hold no From of their
	// own.
	From []ContentSource `json:"from,omitempty"`
}

// SameAs reports that s and o are the same content: a conversation sends its
// tool results again with every request. Content without a call id is the
// same only within one request.
func (s ContentSource) SameAs(o ContentSource) bool {
	if s.Kind != o.Kind || s.Tool != o.Tool || s.Server != o.Server || s.CallID != o.CallID || s.Part != o.Part || s.Finding != o.Finding {
		return false
	}
	// One request can hold several writes, each from its own content.
	if s.Kind == SourceWritten && !slices.EqualFunc(s.From, o.From, ContentSource.SameAs) {
		return false
	}
	return s.CallID != "" || s.Finding != "" || s.RequestID == o.RequestID
}

// SourceRange says which call's result a byte range of Content.Body is.
// Adapters report it from the traffic's own fields.
type SourceRange struct {
	Start, End   int
	Tool, CallID string
	// Server is the tool server the result came from, when the route says.
	Server string
}

// SourcedValues are the values of a record that came from one source. A
// source with no values is a mark (the finding that flagged a session).
type SourcedValues struct {
	Source ContentSource
	Values []ValueHash
}

// SourceList is the sources of one session and label as a ports.ProvenanceStore
// keeps them, with the source of each value under the store's own value key.
// The zero value is empty.
type SourceList[K comparable] struct {
	All []ContentSource
	Of  map[K]int // value: index into All
}

// Add records that values came from s. A value keeps the first source it was
// seen in; a source that adds no value is not listed, unless it is a mark
// (no values). Past MaxSources nothing new is listed. tracked, when not nil,
// limits the values to those the store keeps. It reports whether the list
// changed.
func (l *SourceList[K]) Add(s ContentSource, values []K, tracked func(K) bool) bool {
	at := -1
	for i, x := range l.All {
		if x.SameAs(s) {
			at = i
			break
		}
	}
	changed := false
	list := func() bool {
		if at < 0 && len(l.All) < MaxSources {
			s.Order = len(l.All) + 1
			l.All, at, changed = append(l.All, s), len(l.All), true
		}
		return at >= 0
	}
	if len(values) == 0 {
		list()
		return changed
	}
	for _, v := range values {
		if _, ok := l.Of[v]; ok || tracked != nil && !tracked(v) {
			continue
		}
		if !list() {
			break
		}
		if l.Of == nil {
			l.Of = map[K]int{}
		}
		l.Of[v], changed = at, true
	}
	return changed
}

// Source is where value was first seen.
func (l *SourceList[K]) Source(value K) (ContentSource, bool) {
	i, ok := l.Of[value]
	if !ok || i < 0 || i >= len(l.All) {
		return ContentSource{}, false
	}
	return l.All[i], true
}

// AddTo puts into v what the list of label says about hashes, keyed by key.
func (l *SourceList[K]) AddTo(v *ProvenanceView, label ProvenanceLabel, hashes []ValueHash, key func(int) K) {
	if label == LabelFlagged {
		v.Flagged = append(v.Flagged, l.All...)
		return
	}
	if len(l.Of) == 0 {
		return
	}
	for i, h := range hashes {
		if s, ok := l.Source(key(i)); ok {
			if _, had := v.Sources[h]; !had {
				if v.Sources == nil {
					v.Sources = map[ValueHash]ContentSource{}
				}
				v.Sources[h] = s
			}
		}
	}
}

// HoldDetail is why a call was held, kept with its approval: the decision
// as the log records it, and where the untrusted values came from. It holds
// names, ids and times, never argument values or content.
type HoldDetail struct {
	Event DecisionEvent `json:"event"`
	// Arguments are the affected arguments and their sources.
	Arguments []ArgSource `json:"arguments,omitempty"`
	// ToolName are the sources the called tool's name appears in.
	ToolName []ContentSource `json:"tool_name,omitempty"`
	// Flagged are the sources whose findings marked the session.
	Flagged []ContentSource `json:"flagged,omitempty"`
	// Sensitive names the arguments whose value a detector reported as
	// sensitive data: they are shown masked.
	Sensitive    []string `json:"sensitive,omitempty"`
	SensitiveAll bool     `json:"sensitive_all,omitempty"`
	// Cut: a list reached its bound, so more was affected than is listed.
	Cut bool `json:"cut,omitempty"`
}

// ArgSource is one affected argument.
type ArgSource struct {
	Name string `json:"name"`
	// Sources carry a value of the argument. Empty: no untrusted content
	// whose source was recorded carries it.
	Sources []ContentSource `json:"sources,omitempty"`
}

// MaskedValue stands for an argument value a detector marked sensitive.
const MaskedValue = "[masked: a detector marked this value as sensitive]"

// ShownArguments are the approval's arguments as a person may see them:
// those a detector marked sensitive are masked. The stored arguments, which
// the approval is bound to, do not change.
func (a Approval) ShownArguments() map[string]any {
	if a.Held == nil || len(a.Held.Sensitive) == 0 && !a.Held.SensitiveAll {
		return a.Arguments
	}
	out := make(map[string]any, len(a.Arguments))
	for k, v := range a.Arguments {
		out[k] = v
	}
	names := a.Held.Sensitive
	if a.Held.SensitiveAll {
		names = slices.Collect(maps.Keys(a.Arguments))
	}
	for _, k := range names {
		if _, ok := out[k]; ok {
			out[k] = MaskedValue
		}
	}
	return out
}

// ShownText is s, a sentence about the call, without the values ShownArguments
// masks: a destination that could not be parsed is quoted as written.
func (a Approval) ShownText(s string) string {
	for k, v := range a.ShownArguments() {
		if v != MaskedValue {
			continue
		}
		if raw, ok := a.Arguments[k].(string); ok && len(raw) >= 4 && raw != MaskedValue {
			s = strings.ReplaceAll(s, raw, MaskedValue)
		}
	}
	return s
}
