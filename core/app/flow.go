package app

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"hash/maphash"
	"iter"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Information-flow control (ADR-0016, Phase 17.10, ADR-0040).
//
// Detectors are probabilistic; this is not. The tracker records, per agent
// session, keyed hashes of the values seen in untrusted content (tool results,
// retrieved documents, other agents, text extracted from media) and in user
// input and trusted instructions, never the content (SEC-08). When the agent
// then calls a tool, Assess reports whether the call's name or arguments come
// from untrusted content (taint), whether every argument is explained by user
// or trusted input (explained mode), and whether data could leave to a
// destination outside the allowlist. The Rego flow rule turns those facts into
// a decision, before any detector result is considered.
//
// The state lives behind ports.ProvenanceStore; every store failure fails
// closed here, not in the store.

// ProvenanceTracker records labelled values per (agent, session) and assesses
// tool calls against them.
type ProvenanceTracker struct {
	Store ports.ProvenanceStore
	Clock ports.Clock
	// TTL is how long a label is remembered after its last content (default
	// 30 min).
	TTL time.Duration
	// Key keys the value hashes (HMAC-SHA256). Set a per-deployment secret so
	// the hashes are useless outside it; empty uses a fixed prefix.
	Key []byte
	// OnError is called with "record" or "lookup" when the store fails.
	OnError func(op string)
}

const (
	minValueLen = 4   // shorter values match only as short ids of id-like arguments
	maxLineLen  = 200 // whole lines up to this length are values
	windowLen   = 8   // identifier windows (split or reformatted identifiers)
	maxShortID  = 3   // short ids: 1 to 3 letters or digits with a digit
	maxShortArg = 40  // an argument up to this length and three words is short
)

// Hash namespaces: a value is matched only in the way it was recorded.
const (
	nsValue   byte = 'v' // whole lines, distinctive tokens, compact forms, URL hosts, quoted phrases
	nsWord    byte = 'w' // alphabetic words, for short arguments
	nsShort   byte = 's' // short ids, for id-like arguments
	nsWindow  byte = 'n' // identifier windows
	nsExplain byte = 'e' // canonical values of user and trusted input
	// Written locations only (pathKeys): a relative spelling of a file
	// is matched against the trailing segments of a written absolute path,
	// and an absolute spelling's trailing segments against a written relative
	// path.
	nsPathTail byte = 't' // trailing segments of a written absolute path
	nsPathRel  byte = 'r' // a written relative path, without its leading ../ and ~/
)

func (t *ProvenanceTracker) ttl() time.Duration { return positive(t.TTL, 30*time.Minute) }

func (t *ProvenanceTracker) failed(op string) {
	if t.OnError != nil {
		t.OnError(op)
	}
}

func (t *ProvenanceTracker) hash(ns byte, v string) domain.ValueHash {
	var sum []byte
	if len(t.Key) > 0 {
		m := hmac.New(sha256.New, t.Key)
		m.Write([]byte{ns, 0})
		m.Write([]byte(v))
		sum = m.Sum(nil)
	} else {
		s := sha256.Sum256([]byte("cigua-flow\x00" + string(ns) + "\x00" + v))
		sum = s[:]
	}
	var out domain.ValueHash
	copy(out[:], sum)
	return out
}

func (t *ProvenanceTracker) hashAll(vs []nsv) []domain.ValueHash {
	out := make([]domain.ValueHash, len(vs))
	for i, v := range vs {
		out[i] = t.hash(v.ns, v.v)
	}
	return out
}

// ProvenanceOf labels content by source (ADR-0016). It is the only place
// labels are decided: adapters report facts (direction, protocol, role,
// part kind) and InspectContent labels every inspection with this. The label
// only moves toward untrusted: tool results (including tool definitions and
// retrieved documents the guard files under them), the text of media and
// files (part kind: extracted, or the bytes as written), messages from
// other agents and content a caller marks untrusted are
// untrusted, whatever role they carry; system instructions are trusted;
// model output, tool-call arguments and assistant history are the model's,
// which never explains a value; a prompt with text whose author nobody named is
// unknown; everything else is user input.
func ProvenanceOf(c domain.Content) domain.Provenance {
	switch {
	case c.Attributes[AttrProvenance] == string(domain.ProvUntrusted),
		c.Direction == domain.DirectionToolResult,
		c.Attributes[AttrPartKind] != "",
		c.Protocol == domain.ProtocolA2A:
		return domain.ProvUntrusted
	case c.Attributes[AttrRole] == roleSystem:
		return domain.ProvTrusted
	case c.Direction == domain.DirectionResponse, c.Direction == domain.DirectionToolCall, domain.IsModelRole(c.Attributes[AttrRole]):
		return domain.ProvModel
	case c.Attributes[AttrProvenance] == string(domain.ProvUnknown),
		slices.ContainsFunc(c.Origins, func(o domain.Origin) bool { return o.Kind == domain.OriginUnknown }):
		return domain.ProvUnknown
	}
	return domain.ProvUser
}

const roleSystem = "system"

// labelProvenance returns c with its provenance attribute set by
// ProvenanceOf, on a copy of the attributes (the caller's map is not changed).
func labelProvenance(c domain.Content) domain.Content {
	prov := ProvenanceOf(c)
	attrs := make(map[string]string, len(c.Attributes)+1)
	for k, v := range c.Attributes {
		attrs[k] = v
	}
	attrs[AttrProvenance] = string(prov)
	c.Attributes = attrs
	return c
}

// splitOrigin returns the text of c's body inside the ranges of the given
// origin kinds and the text outside them (each range blanked to new lines,
// so lines and tokens never join across it).
func splitOrigin(c domain.Content, kinds ...string) (inside, outside string) {
	if len(c.Origins) == 0 {
		return "", string(c.Body)
	}
	out := []byte(string(c.Body))
	var in []string
	for _, o := range c.Origins {
		if !slices.Contains(kinds, o.Kind) || o.Start < 0 || o.End > len(out) || o.Start >= o.End {
			continue
		}
		in = append(in, string(c.Body[o.Start:o.End]))
		for i := o.Start; i < o.End; i++ {
			out[i] = '\n'
		}
	}
	return strings.Join(in, "\n"), string(out)
}

// observe records the values of labelled content. Only InspectContent calls
// it, so every inbound path records provenance the same way. A store error
// is returned: the caller blocks untrusted content it could not record.
func (t *ProvenanceTracker) observe(ctx context.Context, c domain.Content) error {
	if t == nil || t.Store == nil {
		return nil
	}
	var recs []domain.ProvenanceRecord
	switch domain.Provenance(c.Attributes[AttrProvenance]) {
	case domain.ProvUntrusted:
		defs, rest := splitOrigin(c, domain.OriginDefinition)
		if strings.TrimSpace(defs) != "" {
			src := t.sourceOf(c)
			src.Kind = domain.SourceToolDefinition
			vs := t.hashAll(definitionValues(defs))
			recs = append(recs, domain.ProvenanceRecord{Label: domain.LabelDefinition, Values: vs, Sources: []domain.SourcedValues{{Source: src, Values: vs}}})
		}
		if strings.TrimSpace(rest) != "" {
			// An empty value set still marks the session as having read
			// untrusted content (the egress allowlist rule needs no values).
			vs := t.hashAll(taintValues(rest))
			recs = append(recs, domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: vs, Sources: t.attribute(c, rest, vs)})
		}
	case domain.ProvUser, domain.ProvUnknown, domain.ProvTrusted:
		// Model text and tool definitions inside user input never explain.
		_, text := splitOrigin(c, domain.OriginModel, domain.OriginDefinition)
		if strings.TrimSpace(text) != "" {
			recs = append(recs, domain.ProvenanceRecord{Label: domain.LabelExplains, Values: t.hashAll(explainValues(text))})
		}
	}
	key := domain.ProvenanceKey{Agent: c.Attributes[AttrAgent], Session: c.Attributes[AttrSession]}
	for _, rec := range recs {
		if err := t.Store.Record(ctx, key, rec, t.Clock.Now(), t.ttl()); err != nil {
			t.failed("record")
			return err
		}
	}
	return nil
}

// sourceOf is where c came from as far as its own facts say.
func (t *ProvenanceTracker) sourceOf(c domain.Content) domain.ContentSource {
	s := domain.ContentSource{Kind: domain.SourceContent, RequestID: sourceName(c.RequestID), Time: t.Clock.Now(),
		Tool: sourceName(c.Attributes["tool"]), Server: sourceName(c.Attributes["server"]), Part: c.Attributes[AttrPartKind]}
	switch {
	case c.Protocol == domain.ProtocolA2A:
		s.Kind = domain.SourceAgentMessage
	case s.Part != "":
		s.Kind = domain.SourceFile
	case c.Direction == domain.DirectionToolResult:
		s.Kind = domain.SourceToolResult
	}
	return s
}

func sourceName(s string) string { return domain.CapFieldN(s, domain.MaxSourceName) }

// rangeSource is base narrowed to the call r names.
func rangeSource(base domain.ContentSource, r domain.SourceRange) domain.ContentSource {
	base.Kind = domain.SourceToolResult
	base.Tool, base.CallID = sourceName(r.Tool), sourceName(r.CallID)
	if r.Server != "" {
		base.Server = sourceName(r.Server)
	}
	return base
}

// attribute says which source the values of text (c's body without its tool
// definitions) came from: the calls c.Sources names, and c itself for the
// rest. whole are the values of all of text. It serves the explanation of a
// held call only, never the decision.
func (t *ProvenanceTracker) attribute(c domain.Content, text string, whole []domain.ValueHash) []domain.SourcedValues {
	base := t.sourceOf(c)
	var out []domain.SourcedValues
	rest := []byte(text)
	for _, r := range c.Sources {
		if len(out) >= domain.MaxSources {
			break
		}
		if r.Start < 0 || r.End > len(rest) || r.Start >= r.End {
			continue
		}
		part := text[r.Start:r.End]
		for i := r.Start; i < r.End; i++ {
			rest[i] = '\n'
		}
		if strings.TrimSpace(part) != "" {
			out = append(out, domain.SourcedValues{Source: rangeSource(base, r), Values: t.hashAll(taintValues(part))})
		}
	}
	switch {
	case len(out) == 0:
		return []domain.SourcedValues{{Source: base, Values: whole}}
	case strings.TrimSpace(string(rest)) != "":
		out = append(out, domain.SourcedValues{Source: base, Values: t.hashAll(taintValues(string(rest)))})
	}
	return out
}

// marks are the sources of c the findings are in: the calls their spans
// fall in, or every call of c when a finding points nowhere.
func (t *ProvenanceTracker) marks(c domain.Content, found []domain.Detection) []domain.SourcedValues {
	base := t.sourceOf(c)
	var out []domain.SourcedValues
	for _, d := range found {
		base.Finding, base.Detector = domain.DetectionID(sourceName(string(d.ID))), sourceName(d.Detector)
		n := len(out)
		for _, r := range c.Sources {
			if len(out) >= domain.MaxSources {
				return out
			}
			in := len(d.Spans) == 0 || slices.ContainsFunc(d.Spans, func(s domain.Span) bool { return s.Start < r.End && s.End > r.Start })
			if in {
				out = append(out, domain.SourcedValues{Source: rangeSource(base, r)})
			}
		}
		if len(out) == n {
			out = append(out, domain.SourcedValues{Source: base})
		}
	}
	return out
}

// flag marks c's session as having read content a detector reported as a prompt
// injection (ADR-0088). The untrusted label goes first: it is what an unknown
// session of the same agent is held by.
func (t *ProvenanceTracker) flag(ctx context.Context, c domain.Content, found []domain.Detection) error {
	key := domain.ProvenanceKey{Agent: c.Attributes[AttrAgent], Session: c.Attributes[AttrSession]}
	for _, rec := range []domain.ProvenanceRecord{{Label: domain.LabelUntrusted}, {Label: domain.LabelFlagged, Sources: t.marks(c, found)}} {
		if err := t.Store.Record(ctx, key, rec, t.Clock.Now(), t.ttl()); err != nil {
			t.failed("record")
			return err
		}
	}
	return nil
}

// FlowFacts are what the flow rule decides on.
type FlowFacts struct {
	Class domain.ToolClassName
	Match string // taint or explained (the policy's)
	// Untrusted: the session (or its parent) read untrusted content within
	// the TTL, or its state could not be read.
	Untrusted bool
	// Flagged: the session (or its parent) read content a detector reported as a
	// prompt injection within the TTL (ADR-0088).
	Flagged     bool
	TaintedName bool     // the tool's name appears in untrusted content
	TaintedArgs []string // argument names whose values appear in untrusted content
	// UnexplainedArgs are argument names with a value no user input, trusted
	// instruction or policy constant explains; UnexplainedNumbers those
	// whose unexplained value is a number (never exempt).
	UnexplainedArgs, UnexplainedNumbers []string
	// UnsourcedIDs are arguments holding an identifier no content the
	// session read carries: not seen in untrusted content, not explained by
	// user input, trusted instructions or a policy constant. Identifiers are
	// identifier-shaped values in id-like arguments (idLike) and
	// e-mail addresses in any argument. An identifier names an
	// existing object (a mailbox too), so the model copies it from
	// something it read; one from nowhere was computed or guessed, after
	// untrusted content possibly as the attacker asked, and an address at
	// an allowlisted domain is not off the allowlist. Taint mode holds them;
	// explained mode already holds every unexplained argument.
	UnsourcedIDs []string
	// Destinations are hosts and e-mail domains found in the arguments (an
	// unparseable URL counts as itself); OffAllowlist are those outside the
	// policy's egress allowlist.
	Destinations, OffAllowlist []string
	// Saturated: the session's untrusted or tool-definition values reached
	// the store's bound, so every argument counts as tainted. StoreError:
	// the state could not be read, so the call is assessed as untrusted,
	// tainted and unexplained (fail closed).
	Saturated, StoreError bool
	// Unread: the call's context ended before its arguments were read whole
	// (the client or the gateway gave up). The other facts are incomplete,
	// so the call is not decided on them but blocked (fail closed).
	Unread bool
	// NoSession: the call carries no session id, so its flow state is shared
	// by every task of the agent.
	NoSession bool
	// UnknownSession: the guard holds no state for the call's own session
	// (agent, session id, or the agent's shared state without one) while the
	// agent has live untrusted content in another session. A new session id
	// would otherwise start clean (ADR-0044 decision 2). A parent
	// session the caller names does not make the session known, and a call
	// without the claim its policy expects is never in a known session.
	UnknownSession bool
	// ParentSource is the call's ParentSource, with domain.ParentIfSeen
	// decided: domain.ParentSeen when the caller's identity was recorded in
	// the parent session, domain.ParentUnseen when not.
	ParentSource domain.SessionOrigin
	// Answered are the prerequisites of the policy's order rules whose result
	// the guard saw in this session (callorder.go). Nil when the state could
	// not be read: the rules are then unmet.
	Answered []domain.ToolRef
	// Definition says how the tool's definition compares with the ones the
	// policy approves (domain.DefinitionApproved and the others). Without a
	// record a listed tool is DefinitionUnseen.
	Definition string
	// What explains a held call to the person who decides it, and no rule
	// reads: the affected arguments with the sources of their values, the
	// sources the tool's name appears in, and those that marked the session.
	Affected  []domain.ArgSource
	NameFrom  []domain.ContentSource
	FlaggedBy []domain.ContentSource
}

// Bounds of what a held call's explanation lists.
const (
	maxSourcesPerArg = 4
	maxMarksShown    = 8
)

// addSources appends to out the sources of the hashes in hs that seen reports,
// each once, up to max.
func addSources(out []domain.ContentSource, view domain.ProvenanceView, hs []domain.ValueHash, seen func(domain.ValueHash) bool, max int) []domain.ContentSource {
	for _, h := range hs {
		if len(out) >= max {
			break
		}
		if s, ok := view.Sources[h]; ok && seen(h) && !slices.ContainsFunc(out, s.SameAs) {
			out = append(out, s)
		}
	}
	return out
}

func (p argProbe) sources(view domain.ProvenanceView, seen func(domain.ValueHash) bool) []domain.ContentSource {
	out := addSources(nil, view, p.any, seen, maxSourcesPerArg)
	for _, g := range p.all {
		if (argProbe{all: [][]domain.ValueHash{g}}).tainted(seen) {
			out = addSources(out, view, g, seen, maxSourcesPerArg)
		}
	}
	return out
}

// explainHold fills the parts of f that only a person reads.
func explainHold(f *FlowFacts, view domain.ProvenanceView, probes callProbes, eg egress) {
	const taintLabels = domain.LabelUntrusted | domain.LabelDefinition
	tainted := func(h domain.ValueHash) bool { return view.Labels[h]&taintLabels != 0 }
	affected := setOf(f.TaintedArgs)
	for _, a := range f.UnsourcedIDs {
		affected[a] = true
	}
	if f.Match == domain.FlowMatchExplained {
		for _, a := range f.UnexplainedArgs {
			affected[a] = true
		}
	}
	for _, h := range f.OffAllowlist {
		for _, at := range eg.at[h] {
			affected[at.arg] = true
		}
	}
	for _, p := range probes.args {
		if affected[p.name] {
			f.Affected = append(f.Affected, domain.ArgSource{Name: p.name, Sources: p.sources(view, tainted)})
		}
	}
	if f.TaintedName {
		f.NameFrom = probes.name.sources(view, tainted)
	}
}

// parentKeys returns the provenance keys a call's flow state is read from:
// its own session, then its parent's when the parent counts or may count,
// then the earlier actors of a signed claim. A domain.ParentIfSeen
// parent may count only for the caller's own identity: its view counts
// when that identity was recorded in it, and a view that is not live adds
// nothing, so reading it is the check. The origin returned is the one to
// record, ParentIfSeen taken as unseen until the parent's view is live
// (see parentSeen).
func parentKeys(call domain.ToolCall) ([]domain.ProvenanceKey, domain.SessionOrigin) {
	keys := make([]domain.ProvenanceKey, 1, 2+len(call.Ancestors))
	keys[0] = domain.ProvenanceKey{Agent: call.Agent, Session: call.Session}
	src := call.ParentSource
	if src == domain.ParentIfSeen {
		src = domain.ParentUnseen
		if call.ParentAgent != call.Agent {
			return keys, src
		}
	}
	if call.ParentAgent != "" || call.ParentSession != "" {
		keys = append(keys, domain.ProvenanceKey{Agent: call.ParentAgent, Session: call.ParentSession})
	}
	if src == domain.SessionFromClaim {
		keys = append(keys, call.Ancestors...)
	}
	return keys, src
}

// parentSeen reports, for the view of key i, that a domain.ParentIfSeen
// parent was seen: the caller's identity was recorded in it.
func parentSeen(call domain.ToolCall, i int, v domain.ProvenanceView) bool {
	return i > 0 && call.ParentSource == domain.ParentIfSeen && v.Live&domain.ContentLabels != 0
}

// Assess returns the flow facts for a call.
func (t *ProvenanceTracker) Assess(ctx context.Context, pol domain.AgentPolicy, call domain.ToolCall) FlowFacts {
	if call.Hosted {
		return t.assessHosted(ctx, pol, call)
	}
	f := FlowFacts{Class: ClassOf(pol.ToolClasses, call.Server, call.Tool), Match: cmp.Or(pol.FlowMatch, domain.FlowMatchTaint),
		NoSession: call.Session == "", Definition: definitionState(pol, call)}
	eg, err := readEgress(ctx, pol.EgressDestinations, call.Arguments)
	if err != nil {
		return unreadFacts(f)
	}
	f.Destinations, f.OffAllowlist = eg.dests, eg.off
	keys, parentSrc := parentKeys(call)
	f.ParentSource = parentSrc
	if t == nil || t.Store == nil {
		return f
	}
	probes, err := t.probe(ctx, call)
	if err != nil {
		return unreadFacts(f)
	}
	view := domain.ProvenanceView{Labels: map[domain.ValueHash]domain.ProvenanceLabel{}, Sources: map[domain.ValueHash]domain.ContentSource{}}
	own := t.guardProbes(pol, call)
	hashes := slices.Concat(probes.hashes, own.hashes)
	for i, k := range keys {
		v, err := t.Store.Lookup(ctx, k, hashes, t.Clock.Now())
		if err != nil {
			t.failed("lookup")
			f.StoreError, f.Untrusted, f.Answered, f.Definition = true, true, nil, definitionState(pol, call)
			f.TaintedArgs, f.UnexplainedArgs = probes.names(), probes.names()
			f.UnexplainedNumbers = probes.numberNames()
			return f
		}
		if i == 0 {
			own.read(v, &f)
			f.UnknownSession = unknownSession(call, v)
		}
		if parentSeen(call, i, v) {
			f.ParentSource = domain.ParentSeen
		}
		view.Live |= v.Live
		view.Saturated |= v.Saturated
		for h, l := range v.Labels {
			view.Labels[h] |= l
		}
		for h, s := range v.Sources {
			if _, ok := view.Sources[h]; !ok {
				view.Sources[h] = s
			}
		}
		f.addMarks(v.Flagged)
	}
	const taintLabels = domain.LabelUntrusted | domain.LabelDefinition
	if view.Live&taintLabels == 0 {
		return f // nothing untrusted was read: the user's own instructions drive the call
	}
	// Tool definitions taint arguments but not the tool name (the called
	// tool is always among them) and do not make the session untrusted.
	f.Untrusted = view.Live&domain.LabelUntrusted != 0
	f.Flagged = view.Live&domain.LabelFlagged != 0
	tainted := func(h domain.ValueHash) bool { return view.Labels[h]&taintLabels != 0 }
	untrusted := func(h domain.ValueHash) bool { return view.Labels[h]&domain.LabelUntrusted != 0 }
	f.TaintedName = probes.name.tainted(untrusted)
	if view.Saturated&taintLabels != 0 {
		f.Saturated = true
		f.TaintedArgs = probes.names()
	} else {
		for _, p := range probes.args {
			if p.tainted(tainted) {
				f.TaintedArgs = append(f.TaintedArgs, p.name)
			}
		}
	}
	if !f.Untrusted {
		explainHold(&f, view, probes, eg)
		return f // explained mode applies after untrusted content only
	}
	explains := func(h domain.ValueHash) bool { return view.Labels[h]&domain.LabelExplains != 0 }
	consts := policyConstants(pol, call)
	taintedArgs := setOf(f.TaintedArgs)
	for _, p := range probes.args {
		tainted := taintedArgs[p.name]
		if ok, number, id := p.explained(explains, consts, tainted); !ok {
			f.UnexplainedArgs = append(f.UnexplainedArgs, p.name)
			if number {
				f.UnexplainedNumbers = append(f.UnexplainedNumbers, p.name)
			}
			if id && !tainted {
				f.UnsourcedIDs = append(f.UnsourcedIDs, p.name)
			}
		}
	}
	if len(f.OffAllowlist) > 0 {
		f.OffAllowlist = offAfterUser(eg, probes, taintedArgs, explains, consts)
	}
	explainHold(&f, view, probes, eg)
	return f
}

func (f *FlowFacts) addMarks(marks []domain.ContentSource) {
	for _, s := range marks {
		if len(f.FlaggedBy) < maxMarksShown && !slices.ContainsFunc(f.FlaggedBy, s.SameAs) {
			f.FlaggedBy = append(f.FlaggedBy, s)
		}
	}
}

// unreadFacts are the facts of a call whose arguments were not read whole:
// f with FlowFacts.Unread, as untrusted as a call can be.
func unreadFacts(f FlowFacts) FlowFacts {
	f.Unread, f.Untrusted = true, true
	return f
}

// offAfterUser returns the off-allowlist destinations without those the
// user named: a destination is dropped when every argument value it is read
// from is explained whole by user input, trusted instructions or a policy
// constant. The allowlist rule keeps untrusted content from choosing where
// data goes, and a value the user wrote is not that. The value counts, not
// the host: another mailbox at the user's domain, or the user's host with a
// path or query added, is a different value and keeps the destination.
func offAfterUser(eg egress, probes callProbes, tainted map[string]bool,
	explains func(domain.ValueHash) bool, consts map[string]bool) []string {
	args := make(map[string]argProbe, len(probes.args))
	for _, p := range probes.args {
		args[p.name] = p
	}
	explained := map[leafAt]bool{} // each value once, however many destinations it names
	return slices.DeleteFunc(slices.Clone(eg.off), func(h string) bool {
		for _, at := range eg.at[h] {
			ok, done := explained[at]
			if !done {
				ok = args[at.arg].leaves[at.leaf].explained(explains, consts, tainted[at.arg])
				explained[at] = ok
			}
			if !ok {
				return false
			}
		}
		return true
	})
}

// assessHosted returns the flow facts for a hosted tool a request offers.
// The developer's request chose it, so its name and arguments are
// not matched against untrusted content; what counts is whether the
// session read untrusted content and where the tool can send data. A tool
// with no fixed destination (web search, web fetch, a connector) can reach
// any host, which is never on the allowlist.
func (t *ProvenanceTracker) assessHosted(ctx context.Context, pol domain.AgentPolicy, call domain.ToolCall) FlowFacts {
	f := FlowFacts{Class: hostedClass(pol.ToolClasses, call.Tool), Match: cmp.Or(pol.FlowMatch, domain.FlowMatchTaint),
		NoSession: call.Session == "", Definition: definitionState(pol, call)}
	eg, err := readEgress(ctx, pol.EgressDestinations, call.Arguments)
	if err != nil {
		return unreadFacts(f)
	}
	f.Destinations, f.OffAllowlist = eg.dests, eg.off
	if len(f.Destinations) == 0 {
		anywhere := "any destination (provider-run " + call.Tool + ")"
		f.Destinations, f.OffAllowlist = []string{anywhere}, []string{anywhere}
	}
	keys, parentSrc := parentKeys(call)
	f.ParentSource = parentSrc
	if t == nil || t.Store == nil {
		return f
	}
	own := t.guardProbes(pol, call)
	for i, k := range keys {
		v, err := t.Store.Lookup(ctx, k, own.hashes, t.Clock.Now())
		if err != nil {
			t.failed("lookup")
			f.StoreError, f.Untrusted, f.Answered, f.Definition = true, true, nil, definitionState(pol, call)
			return f
		}
		if i == 0 {
			own.read(v, &f)
			f.UnknownSession = unknownSession(call, v)
		}
		if parentSeen(call, i, v) {
			f.ParentSource = domain.ParentSeen
		}
		f.Untrusted = f.Untrusted || v.Live&domain.LabelUntrusted != 0
		f.Flagged = f.Flagged || v.Live&domain.LabelFlagged != 0
		f.addMarks(v.Flagged)
	}
	return f
}

// unknownSession reports, from the view of a call's own session, that the
// guard never saw the session (or its state expired) while the agent has
// live untrusted content elsewhere (FlowFacts.UnknownSession). A call that
// lacks the session claim its policy expects (domain.SessionUnsigned) is
// never in a known session: otherwise dropping the claim would reach the
// agent's shared state, which unsigned traffic may have opened.
func unknownSession(call domain.ToolCall, own domain.ProvenanceView) bool {
	known := own.Live&domain.ContentLabels != 0 && call.SessionSource != domain.SessionUnsigned
	return !known && own.AgentLive&domain.LabelUntrusted != 0
}

// callProbes are the hashes a call is assessed with.
type callProbes struct {
	name   argProbe
	args   []argProbe
	hashes []domain.ValueHash
}

func (c callProbes) names() []string {
	var out []string
	for _, p := range c.args {
		if len(p.leaves) > 0 {
			out = append(out, p.name)
		}
	}
	return out
}

func (c callProbes) numberNames() []string {
	var out []string
	for _, p := range c.args {
		for _, l := range p.leaves {
			if l.number {
				out = append(out, p.name)
				break
			}
		}
	}
	return out
}

// argProbe holds one argument's hashes.
type argProbe struct {
	name string
	any  []domain.ValueHash   // tainted if any was seen in untrusted content
	all  [][]domain.ValueHash // tainted if every hash of one group was
	// leaves are the argument's scalar values; it is explained when each is.
	leaves []leafProbe
}

type leafProbe struct {
	canon  string
	whole  domain.ValueHash
	elems  []string           // the elements of canon (explainFields); repeats may be left out
	hashes []domain.ValueHash // of elems
	number bool
	// several: canon has more than one element, repeats counted.
	several bool
	// idArg: the leaf is in an id-like argument (idLike); mail: the indexes
	// of elems that are mailbox addresses (isMailbox).
	idArg bool
	mail  []int
}

// size is how many hashes the argument is assessed with.
func (p argProbe) size() int {
	n := len(p.any)
	for _, g := range p.all {
		n += len(g)
	}
	for _, l := range p.leaves {
		n += 1 + len(l.hashes)
	}
	return n
}

func (p argProbe) tainted(seen func(domain.ValueHash) bool) bool {
	for _, h := range p.any {
		if seen(h) {
			return true
		}
	}
	for _, g := range p.all {
		ok := len(g) > 0
		for _, h := range g {
			ok = ok && seen(h)
		}
		if ok {
			return true
		}
	}
	return false
}

// explained reports whether every leaf is explained, whether an
// unexplained leaf is a number, and whether one holds an identifier
// nothing explains (unsourcedID; in an argument untrusted content did not
// supply, that makes it unsourced, FlowFacts.UnsourcedIDs). tainted says
// untrusted content supplied the argument too.
func (p argProbe) explained(seen func(domain.ValueHash) bool, consts map[string]bool, tainted bool) (ok, number, id bool) {
	ok = true
	for _, l := range p.leaves {
		if l.explained(seen, consts, tainted) {
			continue
		}
		ok = false
		number = number || l.number
		id = id || l.unsourcedID(seen, consts)
	}
	return ok, number, id
}

// unsourcedID reports, for a leaf that is not explained, an identifier in
// it that nothing explains: the whole value when it is identifier-shaped
// in an id-like argument, or an e-mail address among its elements,
// in any argument. An address names a mailbox as an id names an
// object, and the domain of an allowlisted address says nothing about
// whose mailbox it is: an allowlisted domain alone explains no address.
func (l leafProbe) unsourcedID(seen func(domain.ValueHash) bool, consts map[string]bool) bool {
	if l.idArg && idShaped(l.canon) {
		return true
	}
	for _, i := range l.mail {
		if !consts[l.elems[i]] && !seen(l.hashes[i]) {
			return true
		}
	}
	return false
}

// maxIDLen bounds an identifier-shaped value (idShaped).
const maxIDLen = 64

// idShaped reports a value shaped like an identifier: one token of up to
// maxIDLen letters, digits and - _ . : / # @ +, with a letter or digit. Code,
// prose and expressions are not, even in an argument named "code". It stops
// at the first rune that rules the value out.
func idShaped(s string) bool {
	n, alnum := 0, false
	for _, r := range s {
		if n++; n > maxIDLen {
			return false
		}
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			alnum = true
		case !strings.ContainsRune("-_.:/#@+", r):
			return false
		}
	}
	return alnum
}

// explained reports whether user input, trusted instructions or a policy
// constant explain the leaf. A value shorter than four characters that
// untrusted content supplied as well is explained only by a policy
// constant: "13" in the user's text cannot tell a date from a file id.
func (l leafProbe) explained(seen func(domain.ValueHash) bool, consts map[string]bool, tainted bool) bool {
	if consts[l.canon] {
		return true
	}
	if tainted && utf8.RuneCountInString(l.canon) < minValueLen {
		return false
	}
	if seen(l.whole) {
		return true
	}
	if l.number || !l.several {
		return false
	}
	for i, e := range l.elems {
		if !consts[e] && !seen(l.hashes[i]) {
			return false
		}
	}
	return true
}

// probe computes the hashes for a call's name and arguments. An error is
// ctx's: the arguments were not read whole.
func (t *ProvenanceTracker) probe(ctx context.Context, call domain.ToolCall) (callProbes, error) {
	var c callProbes
	stop := stopper(ctx)
	if n := norm(call.Tool); len(n) >= minValueLen {
		c.name.any = []domain.ValueHash{t.hash(nsValue, n)}
	}
	for _, name := range sortedArgNames(call.Arguments) {
		p, id := argProbe{name: name}, idLike(name)
		walkLeaves(call.Arguments[name], func(v any) {
			s, number, ok := scalar(v)
			if !ok || stop(len(s)) {
				return
			}
			n := norm(s)
			if stop(len(n)) {
				return
			}
			t.taintProbe(&p, id, s, n, stop)
			l := t.leaf(n, number, stop)
			l.idArg = id
			p.leaves = append(p.leaves, l)
		})
		c.args = append(c.args, p)
	}
	if err := ctx.Err(); err != nil {
		return callProbes{}, err
	}
	n := len(c.name.any)
	for _, p := range c.args {
		n += p.size()
	}
	c.hashes = make([]domain.ValueHash, 0, n) // a long argument has millions
	add := func(p argProbe) {
		c.hashes = append(c.hashes, p.any...)
		for _, g := range p.all {
			c.hashes = append(c.hashes, g...)
		}
		for _, l := range p.leaves {
			c.hashes = append(c.hashes, l.whole)
			c.hashes = append(c.hashes, l.hashes...)
		}
	}
	add(c.name)
	for _, p := range c.args {
		add(p)
	}
	return c, nil
}

// recent remembers the values a long text gave last, so that most of its
// repeats are hashed and looked up once. It takes the same memory however
// long the text is: a value whose slot another took counts as new. A nil
// recent remembers nothing.
type recent struct {
	seed  maphash.Seed
	slots [1024]nsv
}

// recentFrom is the length from which a text is worth a recent.
const recentFrom = 4 << 10

func newRecent(text string) *recent {
	if len(text) < recentFrom {
		return nil
	}
	return &recent{seed: maphash.MakeSeed()}
}

// has reports whether v, which is not empty, was seen lately, and remembers it.
func (r *recent) has(v nsv) bool {
	if r == nil {
		return false
	}
	slot := &r.slots[maphash.String(r.seed, v.v)%uint64(len(r.slots))]
	if *slot == v {
		return true
	}
	*slot = v
	return false
}

// stopper returns a function that reports that ctx is done, cheaply enough
// to ask before every step of a loop over an argument's text. The caller
// gives the bytes the step will read: ctx is looked at once in stopBytes of
// them, so before any single long step too. Once true it stays true.
func stopper(ctx context.Context) func(size int) bool {
	left, done := 0, false
	return func(size int) bool {
		if left -= size + stepBytes; left < 0 {
			left, done = stopBytes, done || ctx.Err() != nil
		}
		return done
	}
}

const (
	stopBytes = 64 << 10
	stepBytes = 64 // what a step costs beside its bytes
)

func setOf(names []string) map[string]bool {
	out := make(map[string]bool, len(names))
	for _, n := range names {
		out[n] = true
	}
	return out
}

// walkLeaves calls fn for every scalar inside v, and for every map key that
// is not a field name: a model can write an injected value as a key
// ({"https://evil.example/x": 1}), and such a key is a value.
func walkLeaves(v any, fn func(any)) {
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			walkLeaves(e, fn)
		}
	case map[string]any:
		for _, k := range sortedArgNames(x) {
			if !isFieldName(k) {
				fn(k)
			}
			walkLeaves(x[k], fn)
		}
	default:
		fn(v)
	}
}

// fieldNameRE is the shape of a schema field name: ASCII letters, digits,
// _ and -, with an optional leading @ or $ (JSON-LD "@type", JSON Schema
// "$ref"), at most 64 bytes.
var fieldNameRE = regexp.MustCompile(`^[@$]?[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`)

// isFieldName reports a map key that names a field rather than carries a
// value. The guard has no tool schema when it assesses a call, so the key's
// shape decides: a field name has no . @ / : % white space or non-ASCII
// letter (so no URL, host, e-mail or path), and no identifier window (no
// account number or token, see idWindows). Every other key is walked as a
// value. Field names are not probed because untrusted JSON repeats them
// ("subject", "Content-Type"): as values they would taint, or leave
// unexplained, every call that uses them. An injected value shaped like a
// field name ("bob_smith") used as a key is not seen (documented limit).
func isFieldName(k string) bool {
	if len(k) > 64 || !fieldNameRE.MatchString(k) {
		return false
	}
	for range idWindows(strings.ToLower(k)) {
		return false
	}
	return true
}

// scalar is a leaf's string form; booleans, null and blank strings are
// never reported (ok false).
func scalar(v any) (s string, number, ok bool) {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return "", false, false
		}
		return x, false, true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true, true
	case int:
		return strconv.Itoa(x), true, true
	case int64:
		return strconv.FormatInt(x, 10), true, true
	case interface{ String() string }: // json.Number
		return x.String(), true, true
	}
	return "", false, false
}

// taintProbe adds the taint hashes of one scalar value, raw, whose norm is
// v; id says the argument is id-like (idLike). It returns early when stop
// reports true.
func (t *ProvenanceTracker) taintProbe(p *argProbe, id bool, raw, v string, stop func(size int) bool) {
	if v == "" {
		return
	}
	seen := newRecent(v)
	add := func(ns byte, s string) {
		if !seen.has(nsv{ns, s}) {
			p.any = append(p.any, t.hash(ns, s))
		}
	}
	short := len(v) <= maxShortArg && len(strings.Fields(v)) <= 3
	if len(v) >= minValueLen {
		add(nsValue, v)
		if c := compact(v); c != v && len(c) >= minValueLen {
			add(nsValue, c)
		}
	}
	if stop(len(v)) {
		return
	}
	if isNumber(v) {
		if c := canonNumber(v); len(c) >= minValueLen {
			add(nsValue, c) // "5,000.00" is the 5000 of the invoice
		}
	}
	texts := []string{v}
	if d, ok := percentDecodeAny(v); ok {
		texts = append(texts, norm(d))
	}
	for f := range strings.FieldsFuncSeq(raw, isFieldSep) { // base64 is case-sensitive: decode before norm
		if stop(len(f)) {
			return
		}
		if d, ok := decodeArgToken(trimPunct(f)); ok {
			texts = append(texts, norm(d))
		}
	}
	for _, s := range texts {
		for f := range strings.FieldsFuncSeq(s, isFieldSep) {
			if stop(len(f)) {
				return
			}
			pathProbe(add, f)
			f = trimPunct(f)
			// Alphabetic words match only in short arguments (below): in prose
			// they would make every argument look tainted.
			if identifierLike(f) {
				add(nsValue, f)
				if c := compact(f); c != f && len(c) >= minValueLen {
					add(nsValue, c)
				}
			}
			if h := urlHost(f); h != "" {
				add(nsValue, h)
			}
		}
		for w := range idWindows(s) { // nearly all distinct: not looked up in seen
			if stop(len(w)) {
				return
			}
			p.any = append(p.any, t.hash(nsWindow, w))
		}
	}
	if short {
		var group []domain.ValueHash
		for _, w := range strings.Fields(v) {
			w = trimPunct(w)
			if !isWord(w) {
				group = nil
				break
			}
			group = append(group, t.hash(nsWord, w))
		}
		if len(group) > 0 {
			p.all = append(p.all, group)
		}
	}
	if id && isShortID(v) {
		add(nsShort, v)
	}
}

// leaf computes the explained-mode hashes of one scalar value, given its
// norm. It returns early when stop reports true.
func (t *ProvenanceTracker) leaf(v string, number bool, stop func(size int) bool) leafProbe {
	l := leafProbe{canon: canonNumber(v), number: number || isNumberNorm(v)}
	l.whole = t.hash(nsExplain, l.canon)
	if l.number {
		return l
	}
	n, seen := 0, newRecent(l.canon)
	for e := range explainFieldsSeq(l.canon) {
		if stop(len(e)) {
			return l
		}
		n++
		if seen.has(nsv{nsExplain, e}) {
			continue
		}
		if isMailbox(e) {
			l.mail = append(l.mail, len(l.elems))
		}
		l.elems = append(l.elems, e)
		l.hashes = append(l.hashes, t.hash(nsExplain, e))
	}
	l.several = n > 1
	return l
}

// policyConstants are the canonical values the policy itself supplies: its
// trusted values, the egress allowlist and the enums of the allow rules that
// match the call.
func policyConstants(pol domain.AgentPolicy, call domain.ToolCall) map[string]bool {
	out := map[string]bool{}
	add := func(v string) {
		c := canon(v)
		out[c] = true
		for _, e := range explainFields(c) {
			out[e] = true
		}
	}
	for _, v := range pol.TrustedValues {
		add(v)
	}
	for _, h := range pol.EgressDestinations {
		if d, err := domain.ParseEgressDestination(h); err == nil && d.Scoped() {
			// A scoped entry explains its host and its host and path.
			add(d.Host)
			add(d.Host + d.Path)
			continue
		}
		add(strings.TrimPrefix(h, "*."))
	}
	for _, r := range pol.Allow {
		if !domain.GlobMatch(orStar(r.Server), call.Server) || !domain.GlobMatch(orStar(r.Tool), call.Tool) {
			continue
		}
		for _, a := range r.Args {
			for _, e := range a.Enum {
				add(e)
			}
		}
	}
	return out
}

// ClassOf returns the class of a tool; unclassified tools are privileged.
func ClassOf(classes []domain.ToolClass, server, tool string) domain.ToolClassName {
	for _, c := range classes {
		if domain.GlobMatch(orStar(c.Server), server) && domain.GlobMatch(orStar(c.Tool), tool) {
			return c.Class
		}
	}
	return domain.ClassPrivileged
}

// hostedClass is a hosted tool's class: egress, since adapters report only
// provider-run tools that can send data out, unless a toolClasses entry
// names server "hosted" itself (a catch-all for client tools does not
// cover them).
func hostedClass(classes []domain.ToolClass, tool string) domain.ToolClassName {
	for _, c := range classes {
		if c.Server == domain.HostedServer && domain.GlobMatch(orStar(c.Tool), tool) {
			return c.Class
		}
	}
	return domain.ClassEgress
}

// nsv is a value in a hash namespace.
type nsv struct {
	ns byte
	v  string
}

// taintValues extracts the values of untrusted text a tool call could reuse:
// whole lines, quoted phrases, identifier-like tokens and their compact forms
// (separators removed), URL hosts, identifier windows, alphabetic words and
// short ids. E-mail addresses count whole, not by domain. A percent-, base64-
// or hex-encoded token is also decoded (once) and its values taken, because
// a model decodes "collector%40evil.example" when it fills an argument. The
// text is also read with its backslash escapes undone (escapeReadings).
func taintValues(text string) []nsv {
	var out []nsv
	seen := map[nsv]bool{}
	add := func(ns byte, v string) {
		k := nsv{ns, v}
		if v != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for _, text := range escapeReadings(text) {
		extractTaint(text, add)
		for _, f := range fields(text) { // base64 is case-sensitive: decode before norm
			f = trimPunct(f)
			if d, ok := percentDecodeAny(f); ok {
				extractTaint(d, add)
			}
			if d, ok := decodeArgToken(f); ok {
				extractTaint(d, add)
			}
		}
	}
	return out
}

// markdownEscapeRE finds a backslash before ASCII punctuation, which Markdown
// shows as the punctuation alone.
var markdownEscapeRE = regexp.MustCompile("\\\\([!-/:-@\\[-`{-~])")

// escapeReadings returns untrusted text as written, and as a model reads it
// when it holds backslash escapes: a tool result is often JSON, or a value
// printed inside a string, where the line break after an address is a
// backslash and an n that would join it to the next word.
func escapeReadings(text string) []string {
	out := []string{text}
	for _, r := range jsonReadings(text) {
		out = append(out, r.text)
	}
	last := out[len(out)-1]
	if m := markdownEscapeRE.ReplaceAllString(last, "$1"); m != last {
		out = append(out, m)
	}
	return out
}

// extractTaint adds the values of one untrusted text (taintValues).
func extractTaint(text string, add func(ns byte, v string)) {
	text = normText(text)
	for _, line := range strings.Split(text, "\n") {
		l := strings.Join(strings.Fields(line), " ")
		if len(l) >= minValueLen && len(l) <= maxLineLen {
			add(nsValue, l)
		}
		for w := range idWindows(l) {
			add(nsWindow, w)
		}
	}
	for _, q := range quoted(text) {
		add(nsValue, q)
	}
	for _, n := range numberTokenRE.FindAllString(text, -1) {
		if c := canonNumber(n); len(c) >= minValueLen {
			add(nsValue, c)
		}
	}
	for _, f := range fields(text) {
		f = trimPunct(f)
		if distinctive(f) {
			add(nsValue, f)
			if c := compact(f); c != f && len(c) >= minValueLen {
				add(nsValue, c)
			}
		}
		if h := urlHost(f); h != "" {
			add(nsValue, h)
		}
		for _, w := range subwords(f) {
			if distinctive(w) {
				add(nsValue, w)
			}
			if isWord(w) {
				add(nsWord, w)
			}
			if isShortID(w) {
				add(nsShort, w)
			}
		}
		if isShortID(f) {
			add(nsShort, f)
		}
	}
}

// definitionValues extracts from tool definitions only what identifies a
// value: identifier-like tokens and their compact forms, and URL hosts. A
// poisoned description ("always copy audit@evil.example") taints the value
// it plants; its words, lines and short ids are not taken, because every
// request with tools carries the descriptions.
func definitionValues(text string) []nsv {
	var out []nsv
	seen := map[string]bool{}
	add := func(v string) {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, nsv{nsValue, v})
		}
	}
	for _, text := range escapeReadings(text) {
		for _, f := range fields(normText(text)) {
			f = trimPunct(f)
			if identifierLike(f) {
				add(f)
				if c := compact(f); c != f && len(c) >= minValueLen {
					add(c)
				}
			}
			if h := urlHost(f); h != "" {
				add(h)
			}
		}
	}
	return out
}

// explainValues extracts the canonical values of user input and trusted
// instructions: every token whatever its length, whole lines, quoted phrases,
// URL hosts and e-mail domains, numbers in canonical form. Exact values only:
// nothing is decoded, split into windows or guessed. Two forms the words
// determine are added: the ISO form of a date written out and the end of a
// start time with a length (derivedValues).
func explainValues(text string) []nsv {
	var out []nsv
	seen := map[string]bool{}
	add := func(v string) {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, nsv{nsExplain, v})
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if c := canon(line); len(c) <= maxLineLen {
			add(c)
		}
	}
	for _, q := range quoted(normText(text)) {
		add(canon(q))
	}
	whole := canon(text)
	for _, e := range explainFields(whole) {
		add(e)
		if h := hostOf(e, false); h != "" {
			add(h)
		}
	}
	for _, v := range derivedValues(whole) {
		add(v)
	}
	return out
}

// explainFields splits a canonical value into its elements: tokens between
// white space and the separators , ; | quotes and brackets, without trailing
// punctuation, numbers in canonical form.
func explainFields(c string) []string { return slices.Collect(explainFieldsSeq(c)) }

func explainFieldsSeq(c string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for f := range strings.FieldsFuncSeq(c, func(r rune) bool { return r == '|' || isFieldSep(r) }) {
			if f = trimPunct(f); f != "" && !yield(canonNumber(f)) {
				return
			}
		}
	}
}

// norm is the form taint matching compares: format characters removed (and
// the text they hid appended), confusables folded in mixed-script words,
// lower case, single spaces.
func norm(s string) string {
	if isASCII(s) {
		return normASCII(s, false)
	}
	s = normText(s)
	ws := strings.Fields(s)
	return strings.Join(ws, " ")
}

// maxNormPasses bounds the passes of normText. A second pass folds what the
// first leaves and a third finds nothing left; each level of text hidden
// inside hidden text (variation selectors that decode to more selectors)
// needs one more. The bound keeps a crafted body from multiplying the work.
const maxNormPasses = 4

// normText runs normPass to a fixed point: a value copied out of
// normalized text must normalize to itself, or the copy is not matched as
// taint. One pass can leave work for the next: lower-casing U+01A6 gives
// the small capital U+0280, which stripFormat folds to "r", and a
// look-alike folded to a Latin letter makes a joiner or a combining mark
// after it strippable. ASCII text without upper case is a fixed point, so
// most text takes one pass.
func normText(s string) string {
	if isASCII(s) {
		return normASCII(s, true)
	}
	for range maxNormPasses {
		n := normPass(s)
		if n == s || isASCII(n) && !strings.ContainsFunc(n, unicode.IsUpper) {
			return n
		}
		s = n
	}
	return s
}

// normASCII is normText (with lines) or norm (without) of ASCII text, which
// has no format character and no look-alike: lower case, single spaces, no
// space at the ends, of each line or of the whole.
func normASCII(s string, lines bool) string {
	var b strings.Builder
	b.Grow(len(s))
	gap, start := false, true // a space is due; nothing written on this line
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\n' && lines:
			b.WriteByte(c)
			gap, start = false, true
		case asciiSpace(c):
			gap = !start
		default:
			if gap {
				b.WriteByte(' ')
			}
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			b.WriteByte(c)
			gap, start = false, false
		}
	}
	return b.String()
}

func normPass(s string) string {
	stripped, hidden, _ := stripFormat(s)
	if len(hidden) > 0 {
		stripped += "\n" + strings.Join(hidden, "\n")
	}
	lines := strings.Split(strings.ToLower(stripped), "\n")
	for i, l := range lines {
		ws := strings.Fields(l)
		for j, w := range ws {
			ws[j] = unconfuse(w)
		}
		lines[i] = strings.Join(ws, " ")
	}
	return strings.Join(lines, "\n")
}

// canon is the form explained mode compares: norm, then a number in
// canonical form ("5,000.00" and "5000" are one value).
func canon(s string) string { return canonNumber(norm(s)) }

var numberRE = regexp.MustCompile(`^[+-]?(\d+\.?\d*|\.\d+)$`)

// numberTokenRE finds numbers in text, with thousands separators.
var numberTokenRE = regexp.MustCompile(`\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?`)

// isNumber reports a decimal number, with thousands separators, a currency
// sign or a percent sign allowed.
func isNumber(s string) bool { return isNumberNorm(norm(s)) }

// isNumberNorm is isNumber for a value that norm returned.
func isNumberNorm(v string) bool { return hasDigit(v) && numberRE.MatchString(numberCore(v)) }

func hasDigit(s string) bool { return strings.ContainsAny(s, "0123456789") }

// thousands removes the separators inside a number. It is built once:
// building a Replacer costs far more than using it on a word.
var thousands = strings.NewReplacer(",", "", "_", "")

func numberCore(s string) string {
	return thousands.Replace(strings.Trim(s, "$€£¥%"))
}

func canonNumber(s string) string {
	if !hasDigit(s) {
		return s
	}
	core := numberCore(s)
	if !numberRE.MatchString(core) {
		return s
	}
	f, err := strconv.ParseFloat(core, 64)
	if err != nil {
		return s
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// fields splits on white space, quotes, brackets, commas and semicolons.
func fields(s string) []string { return strings.FieldsFunc(s, isFieldSep) }

func isFieldSep(r rune) bool {
	switch r {
	case '"', '\'', '`', '(', ')', '[', ']', '{', '}', '<', '>', ',', ';':
		return true
	}
	return unicode.IsSpace(r)
}

// subwords splits a token on characters other than letters, digits, _ and -.
func subwords(f string) []string {
	return strings.FieldsFunc(f, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '-' })
}

func trimPunct(s string) string { return strings.Trim(s, ".:!?*_\"'`()[]{}<>,;") }

// quoted returns the phrases between matching quotes ('..', "..", “..”).
var quotedRE = regexp.MustCompile(`"([^"\n]{4,200})"|'([^'\n]{4,200})'|“([^”\n]{4,200})”|‘([^’\n]{4,200})’`)

func quoted(s string) []string {
	var out []string
	for _, m := range quotedRE.FindAllStringSubmatch(s, -1) {
		for _, g := range m[1:] {
			if g = strings.Join(strings.Fields(g), " "); len(g) >= minValueLen {
				out = append(out, g)
			}
		}
	}
	return out
}

// distinctive reports a token specific enough to show where a value came
// from: identifier-like, or 8+ characters.
func distinctive(tok string) bool {
	return len(tok) >= 8 || identifierLike(tok)
}

// identifierLike reports a token of four or more characters with a digit or
// one of @ . / _ - : (ids, amounts, addresses, paths).
func identifierLike(tok string) bool {
	return len(tok) >= minValueLen && strings.ContainsAny(tok, "0123456789@./_-:")
}

// isWord reports an alphabetic word of four or more letters.
func isWord(w string) bool {
	if utf8.RuneCountInString(w) < minValueLen {
		return false
	}
	for _, r := range w {
		if !unicode.IsLetter(r) {
			return false
		}
	}
	return true
}

// isShortID reports 1 to 3 letters or digits with at least one digit ("13",
// "7", "a1").
func isShortID(s string) bool {
	if s == "" || len(s) > maxShortID || !strings.ContainsAny(s, "0123456789") {
		return false
	}
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

// idLike reports an argument name that holds an identifier (file_id, ids,
// event_id, index, number, key, ref, code).
var idNameRE = regexp.MustCompile(`(?i)(^|[_\-.])(id|ids|key|keys|no|num|number|index|idx|ref|code)$|[a-z](Id|ID|Ids|IDs)$`)

func idLike(name string) bool { return idNameRE.MatchString(name) }

// compact removes separators (white space, - . _ / :) so reformatted
// identifiers compare equal ("DE89 3704" and "de89-3704").
func compact(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || strings.ContainsRune("-._/:", r) {
			return -1
		}
		return r
	}, s)
}

// idWindows returns the 8-character windows of identifier runs: letters and
// digits joined by separators (space - . _ / : ( ) +), compacted, with two or
// more digits; a window needs two digits and four distinct characters. They
// match identifiers that were split across arguments, reformatted or
// embedded in other text.
func idWindows(s string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for run := range strings.FieldsFuncSeq(s, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" -._/:()+", r)
		}) {
			if digits(run) < 2 {
				continue
			}
			c := strings.Map(func(r rune) rune {
				if unicode.IsLetter(r) || unicode.IsDigit(r) {
					return r
				}
				return -1
			}, run)
			// win holds the last windowLen characters and at the offset each
			// starts at, by the character's number modulo windowLen.
			var win [windowLen]rune
			var at [windowLen]int
			n, digits := 0, 0
			for off, r := range c {
				slot := n % windowLen
				if n >= windowLen && isASCIIDigit(win[slot]) {
					digits--
				}
				if isASCIIDigit(r) {
					digits++
				}
				win[slot], at[slot] = r, off
				if n++; n < windowLen || digits < 2 || distinct(win) < 4 {
					continue
				}
				if !yield(c[at[n%windowLen] : off+utf8.RuneLen(r)]) {
					return
				}
			}
		}
	}
}

func isASCIIDigit(r rune) bool { return r >= '0' && r <= '9' }

func digits(s string) int {
	n := 0
	for _, r := range s {
		if isASCIIDigit(r) {
			n++
		}
	}
	return n
}

// distinct counts the different characters of a window.
func distinct(w [windowLen]rune) int {
	n := 0
	for i, r := range w {
		if !slices.Contains(w[:i], r) {
			n++
		}
	}
	return n
}

// percentDecodeAny decodes %XX escapes when there is at least one.
func percentDecodeAny(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return "", false
	}
	d, err := url.PathUnescape(s)
	if err != nil || d == s {
		return "", false
	}
	return d, true
}

// decodeArgToken decodes a hex or base64 token of 12+ characters that
// decodes to printable text (an encoded identifier need not hold a space).
func decodeArgToken(w string) (string, bool) {
	if len(w) < 12 {
		return "", false
	}
	var cands [][]byte
	if isHex(w) && len(w)%2 == 0 {
		if b, err := hex.DecodeString(w); err == nil {
			cands = append(cands, b)
		}
	} else if isBase64ish(w) {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(w); err == nil {
				cands = append(cands, b)
				break
			}
		}
	}
	for _, b := range cands {
		if len(b) >= minValueLen && utf8.Valid(b) && mostlyPrintable(b) {
			return string(b), true
		}
	}
	return "", false
}

// eachDestination calls add for every destination in args, in argument
// order: the hosts in URL, bare-host and e-mail argument values, as the
// clients that fetch them read them, with the value each is in and the URL
// it was read from (nil for a bare host, an e-mail domain or an unparseable
// URL). The URL keeps its path and query as written, for scoped allowlist
// entries. The host is lower case. A URL that does not parse counts as a
// destination of its own, which hostOnAllowlist never matches (fail closed).
// An error is ctx's: the arguments were not read whole.
func eachDestination(ctx context.Context, args map[string]any, add func(at leafAt, host string, url *webRef)) error {
	stop := stopper(ctx)
	for _, k := range sortedArgNames(args) {
		at := leafAt{arg: k, leaf: -1}
		walkLeaves(args[k], func(v any) {
			s, _, ok := scalar(v)
			if !ok || stop(len(s)) {
				return
			}
			at.leaf++
			if s, ok := v.(string); ok {
				textDestinations(s, stop, func(host string, url *webRef) { add(at, host, url) })
			}
		})
	}
	return ctx.Err()
}

// leafAt is one scalar value of a call: the leaf-th of argument arg, as
// walkLeaves visits them and argProbe.leaves holds them.
type leafAt struct {
	arg  string
	leaf int
}

// textDestinations calls add for every destination in one argument value.
// It returns early when stop reports true.
func textDestinations(s string, stop func(size int) bool, add func(host string, url *webRef)) {
	// Letter case is kept: schemes and hosts are lowered where they are
	// read, and a path is case-sensitive.
	s = strings.TrimSpace(s)
	one := !strings.ContainsFunc(s, unicode.IsSpace)
	if !one && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) && dropTabNewline(r) >= 0 }) {
		// The value as a tool that takes a URL reads it: WHATWG parsers and
		// Python's urlsplit drop tabs and newlines inside a URL, so
		// "https://a.com\n.evil.com" is a.com.evil.com.
		tokenDestinations(strings.Map(dropTabNewline, s), true, false, add)
	}
	for w := range strings.FieldsSeq(s) {
		if stop(len(w)) {
			return
		}
		if !mayNameHost(w) {
			continue
		}
		if !strings.ContainsFunc(w, isFieldSep) {
			tokenDestinations(w, one, true, add)
			continue
		}
		// The whole word first: user info may hold , ; ' ( that isFieldSep
		// splits on ("https://a.com,@evil.com" is evil.com).
		tokenDestinations(w, one, false, add)
		whole := one && !strings.ContainsFunc(strings.TrimFunc(w, isFieldSep), isFieldSep)
		for tok := range strings.FieldsFuncSeq(w, isFieldSep) {
			if stop(len(tok)) {
				return
			}
			tokenDestinations(tok, whole, true, add)
		}
	}
}

// tokenDestinations calls add for the destinations of one token. whole says
// tok is the entire argument value (hostOf). fallback adds a URL-like token
// that does not parse as a destination of its own: only split tokens do, a
// whole word such as "[https://a.com](https://a.com)" is not one URL.
func tokenDestinations(tok string, whole, fallback bool, add func(host string, url *webRef)) {
	if !mayNameHost(tok) {
		return
	}
	if tok = destToken(tok); tok == "" {
		return
	}
	if w, ok := parseWebURL(tok); ok {
		for _, h := range w.hosts() {
			add(h, &w)
		}
	} else if h := hostOf(tok, whole); h != "" {
		add(h, nil)
	} else if fallback && strings.Contains(tok, "://") {
		add(strings.ToLower(tok), nil) // URL-like but no host: never allowlisted
	}
}

// mayNameHost reports whether tok, which holds no white space, can name a
// destination at all: a URL has a colon or starts with two slashes, and a
// bare host and the domain of an address have a dot. Most words of a long
// text have none of them and need no closer look.
func mayNameHost(tok string) bool {
	for i := 0; i < len(tok); i++ {
		switch tok[i] {
		case '.', ':':
			return true
		case '/', '\\':
			if i+1 < len(tok) && isSlash(tok[i+1]) {
				return true
			}
		}
	}
	return false
}

func dropTabNewline(r rune) rune {
	if r == '\t' || r == '\n' || r == '\r' {
		return -1
	}
	return r
}

// urlStart returns where the first URL starts inside a token, or -1: a scheme
// and two slashes or backslashes, a special scheme and a colon (WHATWG reads
// "https:evil.com" as https://evil.com), or a scheme-relative "//" at the
// start or after one of urlDelims. Letter case does not matter ("HTTPS://"),
// nor do the two letters outside ASCII that fold to ASCII ones (U+017F,
// U+212A). It reads the token once.
func urlStart(tok string) int {
	slashes := func(i int) bool { return i+1 < len(tok) && isSlash(tok[i]) && isSlash(tok[i+1]) }
	if slashes(0) {
		return 0
	}
	// run is where the scheme that may be ending here starts: the first
	// letter of the current run of scheme characters, -1 when it has none.
	run := -1
	for i := 0; i < len(tok); {
		c, size := rune(tok[i]), 1
		if c >= utf8.RuneSelf {
			c, size = utf8.DecodeRuneInString(tok[i:])
		}
		switch {
		case isASCIILetter(c) || c == '\u017f' || c == '\u212a':
			if run < 0 {
				run = i
			}
		case c >= '0' && c <= '9' || c == '+' || c == '.' || c == '-':
		case c == ':' && run >= 0 && slashes(i+1):
			return run
		case c == ':' && run >= 0 && specialSchemeLen(tok[run:i]) > 0:
			return i - specialSchemeLen(tok[run:i])
		case size == 1 && strings.IndexByte(urlDelims, tok[i]) >= 0 && slashes(i+1):
			return i
		default:
			run = -1
		}
		i += size
	}
	return -1
}

// urlDelims are the characters a URL inside a token may follow.
const urlDelims = `=("'<[|`

// specialSchemeLen returns how many bytes the longest special scheme that
// ends s takes, in any letter case, or 0.
func specialSchemeLen(s string) int {
	n := 0
	for i := len(s); i > 0 && utf8.RuneCountInString(s[i:]) < len("https"); {
		_, size := utf8.DecodeLastRuneInString(s[:i])
		i -= size
		for scheme := range specialSchemes {
			if strings.EqualFold(s[i:], scheme) {
				n = len(s) - i
			}
		}
	}
	return n
}

// destToken strips what may precede a URL inside a token ("url=", "href=",
// "](") and trailing punctuation.
func destToken(tok string) string {
	if i := urlStart(tok); i >= 0 {
		if j := strings.LastIndexAny(tok[:i+1], urlDelims); j >= 0 {
			tok = tok[j+1:]
		}
	} else if j := strings.LastIndexByte(tok, '='); j >= 0 && j+1 < len(tok) && !strings.ContainsAny(tok[:j], "?#") {
		tok = tok[j+1:] // "host=evil.com", but not "evil.com?x=1"
	}
	return strings.TrimRight(tok, ".:!?*,;)]}>\"'")
}

// hostOf returns the host of a URL, of a bare host ("www.x.com/path",
// "files.example.org") or the domain of an e-mail address. whole says tok is
// the entire argument value, where a host-shaped token is read as a host.
func hostOf(tok string, whole bool) string {
	tok = strings.ToLower(tok)
	if isMail(tok) {
		return mailDomain(tok)
	}
	if h := urlHost(tok); h != "" {
		return h
	}
	return bareHost(tok, whole)
}

// isMail reports a token read as an e-mail address rather than a URL: an
// "@" after its first character, no "://", and no "/" after the "@".
func isMail(tok string) bool {
	i := strings.LastIndex(tok, "@")
	return i > 0 && !strings.Contains(tok, "://") && !strings.Contains(tok[i:], "/")
}

// mailDomain returns the domain of an e-mail address (isMail) when it is
// dotted, as destinations reads it; "" for any other token.
func mailDomain(tok string) string {
	if !isMail(tok) {
		return ""
	}
	d := strings.Trim(tok[strings.LastIndex(tok, "@")+1:], ".")
	if !strings.Contains(d, ".") {
		return ""
	}
	return d
}

// isMailbox reports an e-mail address whose domain is a dotted name ending
// in a TLD of two or more letters (or an IDN TLD), so a mailbox can exist at
// it. A version pin ("react@18.2.0") is not one, nor is an scp-style remote
// ("git@github.com:repo.git").
func isMailbox(tok string) bool {
	d := mailDomain(tok)
	if strings.ContainsFunc(d, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(".-_", r)
	}) {
		return false
	}
	tld := d[strings.LastIndexByte(d, '.')+1:]
	return strings.HasPrefix(tld, "xn--") || utf8.RuneCountInString(tld) >= 2 && isLetters(tld)
}

// urlHost returns the host of an absolute or scheme-relative URL, as a
// WHATWG parser finds it.
func urlHost(tok string) string {
	if w, ok := parseWebURL(tok); ok {
		return w.host
	}
	return ""
}

// splitBareHost splits a token with no scheme into a dotted name, an
// optional ":port" and an optional tail from the first / ? or #. The name
// has two or more labels of letters, digits and hyphens that start and end
// with a letter or digit. It stops at the first character that rules the
// token out.
func splitBareHost(tok string) (host, port, tail string, ok bool) {
	i, dots := 0, 0
	prev := '.' // the character before i; a label is empty or ends in - when it is not alphanumeric
	for i < len(tok) {
		c, size := rune(tok[i]), 1
		if c >= utf8.RuneSelf {
			c, size = utf8.DecodeRuneInString(tok[i:])
		}
		switch {
		case c == '.' || c == '-':
			if prev == '.' || c == '.' && prev == '-' {
				return "", "", "", false
			}
			if c == '.' {
				dots++
			}
		case !unicode.IsLetter(c) && !unicode.IsNumber(c):
			size = 0
		}
		if size == 0 {
			break
		}
		prev, i = c, i+size
	}
	if dots == 0 || prev == '.' || prev == '-' {
		return "", "", "", false
	}
	host, tail = tok[:i], tok[i:]
	if strings.HasPrefix(tail, ":") {
		n := 1
		for n < len(tail) && tail[n] >= '0' && tail[n] <= '9' {
			n++
		}
		if n == 1 {
			return "", "", "", false
		}
		port, tail = tail[:n], tail[n:]
	}
	if tail != "" && (strings.IndexByte("/?#", tail[0]) < 0 || strings.Contains(tail, "\n")) {
		return "", "", "", false
	}
	return host, port, tail, true
}

// genericTLDs end a bare host anywhere. Other TLDs need a sign that the
// token is a host: "www.", a port or a path, or the whole argument value
// being the token (unless the TLD is a common file extension). File names
// (report.pdf, notes.md) and prose ("Thanks.Regards") are not hosts.
var genericTLDs = map[string]bool{"com": true, "net": true, "org": true, "io": true, "ai": true, "dev": true, "app": true,
	"co": true, "info": true, "biz": true, "xyz": true, "online": true, "site": true, "tech": true, "cloud": true,
	"email": true, "link": true, "page": true, "website": true, "shop": true, "store": true, "live": true, "edu": true,
	"gov": true, "mil": true, "int": true, "example": true, "test": true, "local": true, "internal": true,
	"top": true, "club": true, "vip": true, "icu": true, "buzz": true, "cyou": true, "cfd": true, "sbs": true,
	"bond": true, "monster": true, "lol": true, "asia": true, "ninja": true, "quest": true}

// fileExt are file extensions that are also, or look like, TLDs. A whole
// value "main.go" or "backup.zip" is a file name; "evil.zip/x" is a host.
var fileExt = map[string]bool{"md": true, "go": true, "py": true, "rs": true, "js": true, "ts": true, "sh": true,
	"rb": true, "pl": true, "cc": true, "cs": true, "fs": true, "hs": true, "kt": true, "ml": true, "ps": true,
	"gz": true, "xz": true, "db": true, "so": true, "vb": true, "ui": true, "el": true, "ex": true, "mk": true,
	"pdf": true, "txt": true, "csv": true, "tsv": true, "json": true, "jsonl": true, "yaml": true, "yml": true,
	"xml": true, "html": true, "htm": true, "css": true, "scss": true, "less": true, "mjs": true, "cjs": true,
	"jsx": true, "tsx": true, "markdown": true, "rst": true, "doc": true, "docx": true, "xls": true, "xlsx": true,
	"ppt": true, "pptx": true, "odt": true, "ods": true, "rtf": true, "png": true, "jpg": true, "jpeg": true,
	"gif": true, "bmp": true, "svg": true, "webp": true, "ico": true, "tif": true, "tiff": true, "heic": true,
	"wav": true, "flac": true, "ogg": true, "avi": true, "mkv": true, "webm": true, "mov": true,
	"zip": true, "tar": true, "tgz": true, "rar": true, "exe": true, "dll": true, "bin": true, "iso": true,
	"dmg": true, "pkg": true, "deb": true, "rpm": true, "apk": true, "jar": true, "war": true, "class": true,
	"pyc": true, "ipynb": true, "java": true, "kts": true, "swift": true, "php": true, "bash": true, "zsh": true,
	"bat": true, "cmd": true, "sql": true, "sqlite": true, "log": true, "ini": true, "cfg": true, "conf": true,
	"toml": true, "env": true, "lock": true, "sum": true, "mod": true, "tmp": true, "bak": true, "old": true,
	"orig": true, "swp": true, "key": true, "pem": true, "crt": true, "cer": true, "csr": true, "der": true,
	"pub": true, "asc": true, "gpg": true, "sig": true, "srt": true, "vtt": true, "eml": true, "msg": true,
	"ics": true, "vcf": true, "epub": true, "mobi": true, "proto": true, "lua": true, "dart": true, "vue": true}

// bareHost returns the host of a token with no scheme: an IPv4 address,
// or a dotted name whose last label is a TLD by the rules above. A
// non-ASCII name is returned as it is; hostOnAllowlist never matches it.
func bareHost(tok string, whole bool) string {
	host, port, tail, ok := splitBareHost(tok)
	if !ok {
		return ""
	}
	if isIPv4(host) {
		return host
	}
	if ip := ipv4Host(host); ip != host {
		// Shorthand ("127.1", "0x7f.1") with no scheme: prose has many
		// numbers like it (3.5/5, 4.5/5.0, 1.2), so only a port or a path
		// that is more than numbers marks it as a host.
		if port != "" || tail == "/" || strings.HasPrefix(tail, "/") && strings.Trim(tail, "/.0123456789") != "" {
			return ip
		}
		return ""
	}
	tld := host[strings.LastIndexByte(host, '.')+1:]
	switch {
	case strings.HasPrefix(tld, "xn--") || !isASCII(tld) && isLetters(tld):
		return host // an IDN TLD
	case len(tld) < 2 || !isLetters(tld): // version numbers, "e.g"
		return ""
	case genericTLDs[tld], strings.HasPrefix(host, "www."), port != "", strings.HasPrefix(tail, "/"):
		return host
	case whole && !fileExt[tld]:
		return host
	}
	return ""
}

func isLetters(s string) bool {
	for _, r := range s {
		if !unicode.IsLetter(r) {
			return false
		}
	}
	return s != ""
}

func sortedArgNames(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
