package app

import (
	"context"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// The egress allowlist of flow control (ADR-0016): plain host entries, and
// entries scoped to a path prefix or a required query value (amendment 4).
// A scoped entry exists for APIs where the host alone says nothing
// about whose account receives the data: an upload to huggingface.co, or to
// a SaaS API under the attacker's own tenant, reaches the same host as the
// deployment's own use.

// egressAllowlist splits the policy's entries into plain hosts (normalized
// for hostOnAllowlist) and scoped entries. An entry that does not parse is
// left out: it allows nothing (the CRD conversion refuses it first).
func egressAllowlist(entries []string) (hosts []string, scoped []domain.EgressDestination) {
	for _, e := range entries {
		d, err := domain.ParseEgressDestination(e)
		switch {
		case err != nil || d.Host == "":
		case d.Scoped():
			scoped = append(scoped, d)
		default:
			hosts = append(hosts, d.Host)
		}
	}
	return hosts, scoped
}

// egress is what a call's arguments say about where data goes: the
// destinations, those outside the allowlist, and the values each is in.
// A call's arguments are read for it once.
type egress struct {
	dests, off []string
	at         map[string][]leafAt
}

// readEgress returns the destinations in a call's arguments and those
// outside the allowlist. A host that only a scoped entry covers is allowed
// only where it appears in a URL inside that entry's scope; anywhere else (a
// bare host, an e-mail domain, a host whose path sits in another argument)
// the scope cannot be checked, so it is off the allowlist. An error is
// ctx's: the arguments were not read whole, and nothing is returned that
// could pass for a call without destinations.
func readEgress(ctx context.Context, entries []string, args map[string]any) (egress, error) {
	hosts, scoped := egressAllowlist(entries)
	eg, off := egress{at: map[string][]leafAt{}}, map[string]bool{}
	err := eachDestination(ctx, args, func(at leafAt, host string, url *webRef) {
		seen := eg.at[host]
		if len(seen) == 0 {
			eg.dests = append(eg.dests, host)
		}
		if len(seen) == 0 || seen[len(seen)-1] != at {
			eg.at[host] = append(seen, at)
		}
		if off[host] || hostOnAllowlist(host, hosts) || url != nil && inEgressScope(host, *url, scoped) {
			return
		}
		off[host] = true
		eg.off = append(eg.off, host)
	})
	if err != nil {
		return egress{}, err
	}
	return eg, nil
}

// inEgressScope reports whether host, as found in w, is inside a scoped
// entry. A URL that parsers read two ways (another host for RFC 3986), or
// that carries user info (where a credential can ride), is never inside.
func inEgressScope(host string, w webRef, scoped []domain.EgressDestination) bool {
	if len(scoped) == 0 || w.alt != "" || w.hasUser || !plainHost(host) {
		return false
	}
	for _, d := range scoped {
		if hostAllowed(host, []string{d.Host}) && pathInScope(w.path, d.Path) && queryInScope(w.query, d.Query) {
			return true
		}
	}
	return false
}

// pathInScope reports whether every reading of the raw URL path stays under
// prefix, segment by segment. The readings are those of the servers and
// proxies that may receive it:
//
//   - WHATWG and RFC 3986: dot segments removed from the raw path, with
//     "%2e" read as "." (WHATWG);
//   - a server that percent-decodes first (so "%2f" is "/" and "%5c" is
//     "\", read as "/" by Windows servers) and then removes dot segments;
//   - the same with ";parameters" dropped from each segment (Tomcat reads
//     "..;" as "..");
//   - the same with runs of "/" merged (nginx merge_slashes).
//
// A path that still holds a valid escape after one decoding (double
// encoding) is never in scope.
func pathInScope(raw, prefix string) bool {
	if prefix == "" {
		return true
	}
	if raw == "" {
		raw = "/"
	}
	decoded := lenientUnescape(raw)
	if hasEscape(decoded) {
		return false
	}
	decoded = strings.ReplaceAll(decoded, `\`, "/")
	readings := []string{
		removeDotSegments(raw, true),
		removeDotSegments(decoded, false),
		removeDotSegments(dropParams(decoded), false),
		removeDotSegments(mergeSlashes(decoded), false),
	}
	for _, p := range readings {
		if p != prefix && !strings.HasPrefix(p, prefix+"/") {
			return false
		}
	}
	return true
}

// queryInScope reports whether the raw query holds every required value: a
// parameter whose key is exactly the required key, and no parameter of
// that key in any letter case (ASP.NET reads keys case-insensitively) with
// another value (servers keep the first or the last of repeated keys). A
// query with ";" is out of scope: some servers split pairs on it.
func queryInScope(raw string, want map[string]string) bool {
	if len(want) == 0 {
		return true
	}
	if strings.Contains(raw, ";") {
		return false
	}
	q := webRef{query: raw}.queryValues()
	for k, v := range want {
		if len(q[k]) == 0 {
			return false
		}
		for key, vals := range q {
			if !strings.EqualFold(key, k) {
				continue
			}
			for _, got := range vals {
				if got != v {
					return false
				}
			}
		}
	}
	return true
}

// removeDotSegments resolves "." and ".." segments as RFC 3986 §5.2.4 and
// the WHATWG path parser do; whatwg also reads "%2e" (any case) as ".". Empty
// segments are kept: "//x" is not "/x" to a server that does not merge
// slashes.
func removeDotSegments(p string, whatwg bool) string {
	segs := strings.Split(p, "/")
	out := make([]string, 0, len(segs))
	for i, s := range segs {
		if whatwg {
			s2 := strings.ReplaceAll(strings.ToLower(s), "%2e", ".")
			if s2 == "." || s2 == ".." {
				s = s2
			}
		}
		last := i == len(segs)-1
		switch s {
		case ".":
			if last {
				out = append(out, "")
			}
		case "..":
			if len(out) > 1 {
				out = out[:len(out)-1]
			}
			if last {
				out = append(out, "")
			}
		default:
			out = append(out, s)
		}
	}
	r := strings.Join(out, "/")
	if !strings.HasPrefix(r, "/") {
		r = "/" + r
	}
	return r
}

// dropParams removes ";parameters" from each path segment.
func dropParams(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if j := strings.IndexByte(s, ';'); j >= 0 {
			segs[i] = s[:j]
		}
	}
	return strings.Join(segs, "/")
}

func mergeSlashes(p string) string {
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	return p
}

// hasEscape reports a valid percent escape in s.
func hasEscape(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '%' && isHexRune(rune(s[i+1])) && isHexRune(rune(s[i+2])) {
			return true
		}
	}
	return false
}
