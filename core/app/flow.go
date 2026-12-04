package app

import (
	"crypto/sha256"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Information-flow control (ADR-0016, Phase 17.10).
//
// Detectors are probabilistic; this is not. The tracker remembers, per agent
// session, which values appeared in untrusted content (tool results,
// retrieved documents, other agents, text extracted from media). It keeps
// only SHA-256 hashes of those values, never the content (SEC-08). When the
// agent then calls a tool, Assess reports whether the call's name or
// arguments come from untrusted content and whether data could leave to a
// destination outside the allowlist. The Rego flow rule turns those facts
// into a decision, before any detector result is considered.

// ProvenanceTracker records untrusted values per (agent, session).
type ProvenanceTracker struct {
	Clock ports.Clock
	// TTL is how long a session's untrusted values are remembered (default
	// 30 min after the last observation).
	TTL time.Duration
	// MaxValues bounds the hashes kept per session (default 20000); MaxSessions
	// bounds sessions (default 10000, oldest evicted).
	MaxValues, MaxSessions int

	mu       sync.Mutex
	sessions map[string]*taint
	order    []string
}

type taint struct {
	values map[[16]byte]struct{}
	last   time.Time
}

const minValueLen = 4 // shorter tokens ("the", ids like "42") carry no signal

// ProvenanceOf labels content by source (ADR-0016). It is the only place
// labels are decided: adapters report facts (direction, protocol, role,
// part kind) and InspectContent labels every inspection with this. The label
// only moves toward untrusted: tool results (including tool definitions and
// retrieved documents the guard files under them), text extracted from media,
// messages from other agents and content a caller marks untrusted are
// untrusted, whatever role they carry; system instructions are trusted;
// everything else is user input.
func ProvenanceOf(c domain.Content) domain.Provenance {
	switch {
	case c.Attributes[AttrProvenance] == string(domain.ProvUntrusted),
		c.Direction == domain.DirectionToolResult,
		c.Attributes[AttrPartKind] != "",
		c.Protocol == domain.ProtocolA2A:
		return domain.ProvUntrusted
	case c.Attributes[AttrRole] == roleSystem:
		return domain.ProvTrusted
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

// observe records the values in untrusted text. Only InspectContent calls
// it, so every inbound path records provenance the same way.
func (t *ProvenanceTracker) observe(agent, session, text string) {
	if t == nil || strings.TrimSpace(text) == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sessions == nil {
		t.sessions = map[string]*taint{}
	}
	k := agent + "\x00" + session
	s, ok := t.sessions[k]
	if !ok {
		s = &taint{values: map[[16]byte]struct{}{}}
		t.sessions[k] = s
		t.order = append(t.order, k)
		maxS := t.MaxSessions
		if maxS <= 0 {
			maxS = 10000
		}
		for len(t.order) > maxS {
			delete(t.sessions, t.order[0])
			t.order = t.order[1:]
		}
	}
	s.last = t.Clock.Now()
	maxV := t.MaxValues
	if maxV <= 0 {
		maxV = 20000
	}
	for _, v := range valuesOf(text) {
		if len(s.values) >= maxV {
			break
		}
		s.values[hashValue(v)] = struct{}{}
	}
}

// FlowFacts are what the flow rule decides on.
type FlowFacts struct {
	Class       domain.ToolClassName
	Untrusted   bool     // the session read untrusted content
	TaintedName bool     // the tool's name appears in untrusted content
	TaintedArgs []string // argument names whose values appear in untrusted content
	// Destinations are hosts and e-mail domains found in the arguments;
	// OffAllowlist are those outside the policy's egress allowlist.
	Destinations, OffAllowlist []string
}

// Assess returns the flow facts for a call.
func (t *ProvenanceTracker) Assess(pol domain.AgentPolicy, call domain.ToolCall) FlowFacts {
	f := FlowFacts{Class: ClassOf(pol.ToolClasses, call.Server, call.Tool)}
	allow := normalizeHosts(pol.EgressDestinations)
	for _, d := range destinations(call.Arguments) {
		f.Destinations = append(f.Destinations, d)
		if !hostAllowed(d, allow) {
			f.OffAllowlist = append(f.OffAllowlist, d)
		}
	}
	if t == nil {
		return f
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.sessions[call.Agent+"\x00"+call.Session]
	ttl := t.TTL
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	if s == nil || len(s.values) == 0 || t.Clock.Now().Sub(s.last) > ttl {
		return f
	}
	f.Untrusted = true
	has := func(v string) bool { _, ok := s.values[hashValue(v)]; return ok }
	if name := normValue(call.Tool); len(name) >= minValueLen && has(name) {
		f.TaintedName = true
	}
	for _, name := range sortedArgNames(call.Arguments) {
		if argTainted(call.Arguments[name], has) {
			f.TaintedArgs = append(f.TaintedArgs, name)
		}
	}
	return f
}

// argTainted reports whether a value, or any value token inside it, appears
// in untrusted content.
func argTainted(v any, has func(string) bool) bool {
	switch x := v.(type) {
	case string:
		if n := normValue(x); len(n) >= minValueLen && has(n) {
			return true
		}
		for _, tok := range strings.Fields(x) {
			tok = normValue(strings.Trim(tok, "\"'`()[]{}<>,;.:!?*_"))
			if distinctive(tok) && has(tok) {
				return true
			}
			if h := hostOf(tok); h != "" && has(h) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if argTainted(e, has) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if argTainted(e, has) {
				return true
			}
		}
	}
	return false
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

// valuesOf extracts the values a tool call could reuse: e-mail addresses,
// URLs and their hosts, and word tokens of four or more characters, all
// lower-cased. Whole short lines are kept too, so a value with spaces
// ("wire 5000 to account 12345") still matches as a whole.
func valuesOf(text string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		v = normValue(v)
		if len(v) >= minValueLen && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if l := strings.TrimSpace(line); len(l) <= 200 {
			add(l)
		}
	}
	for _, f := range strings.FieldsFunc(text, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("\"'`()[]{}<>,;", r)
	}) {
		f = strings.Trim(f, ".:!?*_")
		if distinctive(f) {
			add(f)
		}
		if h := hostOf(f); h != "" {
			add(h)
		}
		for _, w := range strings.FieldsFunc(f, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '-' }) {
			if distinctive(w) {
				add(w)
			}
		}
	}
	return out
}

// distinctive reports a token specific enough to show where a value came
// from: identifier-like (digits, "@", ".", "/", "_", "-") or 8+ characters.
// Common words would make every argument look tainted.
func distinctive(tok string) bool {
	if len(tok) >= 8 {
		return true
	}
	return len(tok) >= minValueLen && strings.ContainsAny(tok, "0123456789@./_-:")
}

func normValue(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func hashValue(v string) [16]byte {
	h := sha256.Sum256([]byte("cigua-flow\x00" + v))
	var out [16]byte
	copy(out[:], h[:16])
	return out
}

// destinations returns hosts in URL, host and e-mail argument values.
func destinations(args map[string]any) []string {
	var out []string
	seen := map[string]bool{}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			for _, tok := range strings.Fields(x) {
				if h := hostOf(strings.Trim(tok, "\"'<>(),;")); h != "" && !seen[h] {
					seen[h] = true
					out = append(out, h)
				}
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	for _, k := range sortedArgNames(args) {
		walk(args[k])
	}
	return out
}

// hostOf returns the host of a URL or the domain of an e-mail address.
func hostOf(tok string) string {
	tok = strings.ToLower(tok)
	if i := strings.LastIndex(tok, "@"); i > 0 && !strings.Contains(tok, "://") && !strings.Contains(tok[i:], "/") {
		d := tok[i+1:]
		if strings.Contains(d, ".") {
			return strings.Trim(d, ".")
		}
		return ""
	}
	if strings.Contains(tok, "://") {
		if u, err := url.Parse(tok); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	return ""
}

func sortedArgNames(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
