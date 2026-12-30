package app

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// Locations the agent writes (ADR-0016 amendment 5). A value
// from untrusted content can be written to a file and then used by
// reference: "run /tmp/job.sh" carries no tainted value, yet the script
// holds the injected command. When a call writes to a location named in its
// arguments (a toolClasses entry's writesTo), or a privileged call's
// command line redirects into a file or pipes into tee, and the flow rule
// would count the call's values as untrusted, the location itself becomes
// an untrusted value of the session. A later call that names it, as a whole
// argument or as a path token in a command, in any spelling of the same
// file (a file:// URL, ./ and .., a relative spelling of an absolute path or
// the reverse), is then tainted like any value seen in untrusted content.
// Reading the file back needs nothing new: a tool result is untrusted
// whatever the tool's class.

// errUnreadWrites is returned for a command line that writes more than
// maxWrites files or nests launchers or command substitutions deeper than
// maxUnwrapDepth: dummy writes or wrappers must not hide the file that
// matters.
var errUnreadWrites = errors.New("the command writes more files, or nests more launchers, than are read")

// MarkWritten records the written locations of call when its facts f show
// untrusted values: a tainted argument, a saturated value set, or (explained
// mode, after untrusted content) an argument nothing explains. The locations
// are its writesTo arguments and, for a privileged call (code execution, and
// every tool the policy does not name), the files its string arguments
// write by redirection, tee or a command that writes a file it is given
// (commandWrites). A store error, and a command line whose writes are not all
// read (errUnreadWrites), is returned: the caller fails closed, since a
// location it could not record would launder the value.
func (t *ProvenanceTracker) MarkWritten(ctx context.Context, pol domain.AgentPolicy, call domain.ToolCall, f FlowFacts) error {
	if t == nil || t.Store == nil || call.Hosted || f.StoreError {
		return nil
	}
	tc, _ := toolClassOf(pol.ToolClasses, call.Server, call.Tool)
	runs := f.Class == domain.ClassPrivileged
	if len(tc.WritesTo) == 0 && !runs {
		return nil
	}
	untrusted := len(f.TaintedArgs) > 0 || f.Saturated || f.Match == domain.FlowMatchExplained && f.Untrusted && len(f.UnexplainedArgs) > 0
	if !untrusted {
		return nil
	}
	var vals []nsv
	all := true
	for _, name := range tc.WritesTo {
		walkLeaves(call.Arguments[name], func(v any) {
			if s, _, ok := scalar(v); ok {
				vals = append(vals, locationValues(s)...)
			}
		})
	}
	if runs {
		for _, name := range sortedArgNames(call.Arguments) {
			walkLeaves(call.Arguments[name], func(v any) {
				if s, ok := v.(string); ok {
					files, whole := commandWrites(s)
					all = all && whole
					for _, w := range files {
						vals = append(vals, locationValues(w)...)
					}
				}
			})
		}
	}
	if !all {
		return errUnreadWrites
	}
	if len(vals) == 0 {
		return nil
	}
	rec := domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: t.hashAll(vals)}
	// For the explanation of a later hold only: what names these locations.
	rec.Sources = []domain.SourcedValues{{Source: t.writtenSource(call, f), Values: rec.Values}}
	if err := t.Store.Record(ctx, domain.ProvenanceKey{Agent: call.Agent, Session: call.Session}, rec, t.Clock.Now(), t.ttl()); err != nil {
		t.failed("record")
		return err
	}
	return nil
}

// writtenSource is the source of the locations call writes: the call, and the
// sources of its held values. A value that is itself a written location
// passes its origins on, so the record stays one step deep.
func (t *ProvenanceTracker) writtenSource(call domain.ToolCall, f FlowFacts) domain.ContentSource {
	s := domain.ContentSource{Kind: domain.SourceWritten, Tool: sourceName(call.Tool), Server: sourceName(call.Server),
		RequestID: sourceName(call.RequestID), Time: t.Clock.Now()}
	add := func(o domain.ContentSource) {
		if len(s.From) < maxSourcesPerArg && !slices.ContainsFunc(s.From, o.SameAs) {
			o.From = nil
			s.From = append(s.From, o)
		}
	}
	for _, a := range f.Affected {
		for _, o := range a.Sources {
			if o.Kind != domain.SourceWritten {
				add(o)
				continue
			}
			for _, inner := range o.From {
				add(inner)
			}
		}
	}
	return s
}

// locationValues are the forms of a written location that taint matching
// compares (taintProbe): the whole value and its path token, as written,
// and, when it reads as a file path (filePath), the path cleaned
// ("/tmp/./a//b" is "/tmp/a/b", "file:///tmp/a" is "/tmp/a") and its
// pathKeys. Shorter than minValueLen: nothing.
func locationValues(raw string) []nsv {
	var out []nsv
	add := func(ns byte, s string) {
		if len(s) < minValueLen || slices.Contains(out, nsv{ns, s}) {
			return
		}
		out = append(out, nsv{ns, s})
	}
	n := norm(raw)
	add(nsValue, n)            // the whole argument
	add(nsValue, trimPunct(n)) // a token inside a command
	if clean, abs, ok := filePath(n); ok {
		add(nsValue, clean)
		addPathKeys(add, clean, abs, false)
	}
	return out
}

// pathProbe adds the hashes by which a token of a later call matches a
// written location: the path it names, cleaned, and its pathKeys in
// the namespace of the other kind of spelling. A "name=value" token is also
// read for its value (--script=/tmp/x.sh).
func pathProbe(add func(byte, string), tok string) {
	tok = strings.TrimRight(tok, ".:!?*")
	cands := []string{tok}
	if _, v, ok := strings.Cut(tok, "="); ok {
		cands = append(cands, v)
	}
	for _, c := range cands {
		clean, abs, ok := filePath(c)
		if !ok {
			continue
		}
		if clean != tok && len(clean) >= minValueLen { // the token itself is probed as written
			add(nsValue, clean)
		}
		addPathKeys(add, clean, abs, true)
	}
}

// addPathKeys adds the pathKeys of a cleaned path: a written path's in the
// namespace of its kind (nsPathTail when absolute, nsPathRel when
// relative), a probe's in the other kind's, so a relative spelling meets an
// absolute one.
func addPathKeys(add func(byte, string), clean string, abs, probe bool) {
	ns := nsPathRel
	if abs != probe {
		ns = nsPathTail
	}
	for _, k := range pathKeys(clean, abs) {
		add(ns, k)
	}
}

// maxPathTails bounds the trailing segments kept of one absolute path.
const maxPathTails = 8

// filePath reads tok as a file path: a file: URL's path, percent-decoded
// (file:///x, file://localhost/x, file:/x, a Windows drive after the
// slash, a UNC host kept as //host), else a token with a slash or
// backslash, or a file name with an extension. Backslashes become slashes
// and ., .. and repeated slashes are resolved. abs reports a path from a
// root, a drive or a UNC host. ok is false for anything else, and for a URL
// of another scheme.
func filePath(tok string) (clean string, abs, ok bool) {
	s := tok
	switch {
	case len(s) >= 5 && strings.EqualFold(s[:5], "file:"):
		s = s[5:]
		if rest, auth := strings.CutPrefix(s, "//"); auth {
			host, p, _ := strings.Cut(rest, "/")
			if s = "/" + p; host != "" && !strings.EqualFold(host, "localhost") {
				s = "//" + host + s
			}
		}
		if s = lenientUnescape(s); len(s) >= 3 && s[0] == '/' && isASCIILetter(rune(s[1])) && s[2] == ':' {
			s = s[1:] // file:///C:/x
		}
	case strings.Contains(s, "://"):
		return "", false, false
	case !strings.ContainsAny(s, `/\`) && !isFileName(s):
		return "", false, false
	}
	s = strings.ReplaceAll(s, `\`, "/")
	unc := strings.HasPrefix(s, "//") && !strings.HasPrefix(s, "///")
	if clean = path.Clean(s); unc {
		clean = "/" + clean
	}
	abs = strings.HasPrefix(clean, "/") || len(clean) >= 2 && clean[1] == ':' && isASCIILetter(rune(clean[0]))
	return clean, abs, clean != "."
}

// isFileName reports a name with an extension: a dot after the first
// character, then one to eight letters and digits starting with a letter.
func isFileName(s string) bool {
	i := strings.LastIndexByte(s, '.')
	ext := s[i+1:]
	if i < 1 || len(ext) == 0 || len(ext) > 8 || !isASCIILetter(rune(ext[0])) {
		return false
	}
	for _, c := range ext {
		if !isASCIILetter(c) && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// pathKeys are the keys that match a relative and an absolute spelling of
// one file whatever the agent's working directory, which the guard does not
// know: the trailing segments of an absolute path (a relative spelling of it
// ends with one of them), and a relative path without its leading ../ and ~/.
// A written absolute path's keys are kept in nsPathTail and a written
// relative path's in nsPathRel; a later call probes the other namespace. So
// two absolute spellings, or two relative ones, match only whole, and two
// files with one name in different directories do not match.
func pathKeys(clean string, abs bool) []string {
	if !abs {
		for {
			if rest, ok := strings.CutPrefix(clean, "../"); ok {
				clean = rest
			} else if rest, ok := strings.CutPrefix(clean, "~/"); ok {
				clean = rest
			} else {
				break
			}
		}
		if clean == ".." || clean == "~" || len(clean) < minValueLen {
			return nil
		}
		return []string{clean}
	}
	rest := strings.TrimLeft(clean, "/")
	if len(rest) >= 2 && rest[1] == ':' {
		rest = strings.TrimLeft(rest[2:], "/") // the drive
	}
	var out []string
	for end := len(rest); len(out) < maxPathTails; {
		i := strings.LastIndexByte(rest[:end], '/')
		if tail := rest[i+1:]; len(tail) >= minValueLen {
			out = append(out, tail)
		}
		if i < 0 {
			break
		}
		end = i
	}
	return out
}

// toolClassOf returns the toolClasses entry that decides a tool's class
// (the first match, as ClassOf).
func toolClassOf(classes []domain.ToolClass, server, tool string) (domain.ToolClass, bool) {
	for _, c := range classes {
		if domain.GlobMatch(orStar(c.Server), server) && domain.GlobMatch(orStar(c.Tool), tool) {
			return c, true
		}
	}
	return domain.ToolClass{}, false
}
