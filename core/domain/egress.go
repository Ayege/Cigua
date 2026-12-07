package domain

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// EgressDestination is one flow.egressDestinations entry (ADR-0016,
// amendment 4). Host also covers its subdomains, as every allowlist entry
// does. A scoped entry also names a path prefix, required query values or
// both: "huggingface.co/acme/" or "api.example.com/v1/files?tenant=acme".
type EgressDestination struct {
	// Host is lower case, without a leading "*." (subdomains always match).
	Host string
	// Path is a path prefix that starts with "/" and has no trailing "/";
	// "" means any path. It matches whole segments: "/acme" covers "/acme"
	// and "/acme/x", not "/acme-evil".
	Path string
	// Query holds required query parameters: the key exactly as written,
	// and the one value every parameter of that key (in any letter case)
	// must have.
	Query map[string]string
}

// Scoped reports an entry with a path prefix or a required query value.
func (d EgressDestination) Scoped() bool { return d.Path != "" || len(d.Query) > 0 }

// String renders the entry in the form ParseEgressDestination reads.
func (d EgressDestination) String() string {
	s := d.Host + d.Path
	if len(d.Query) > 0 {
		q := url.Values{}
		for k, v := range d.Query {
			q.Set(k, v)
		}
		s += "?" + q.Encode()
	}
	return s
}

var errEgressEntry = errors.New("invalid egress destination")

// ParseEgressDestination reads one flow.egressDestinations entry: a host
// ("example.com", "*.example.com"), optionally followed by a path prefix and
// a query of required key=value pairs. A plain host entry is read as it
// always was. A scoped entry is refused when it could be read two ways: a
// scheme, a port, user info, a fragment, a percent escape, a backslash, a
// ";", an empty or dot segment in the path, or a query pair without a key
// or value.
func ParseEgressDestination(s string) (EgressDestination, error) {
	s = strings.TrimSpace(s)
	i := strings.IndexAny(s, "/?")
	if i < 0 {
		// A plain host entry, unchanged since ADR-0016.
		h := strings.TrimPrefix(s, "*")
		return EgressDestination{Host: strings.ToLower(strings.TrimPrefix(h, "."))}, nil
	}
	host, rest := s[:i], s[i:]
	fail := func(why string) (EgressDestination, error) {
		return EgressDestination{}, fmt.Errorf("%w %q: %s", errEgressEntry, s, why)
	}
	if strings.Contains(s, "://") {
		return fail("give the host without a scheme (the scheme is not checked)")
	}
	host = strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(host, "*"), "."))
	if host == "" || strings.ContainsAny(host, ":@[]%\\ ") {
		return fail("a scoped entry needs a plain host name, without port or user info")
	}
	if strings.ContainsAny(rest, "#%\\; \t\r\n") {
		return fail("a fragment, percent escape, backslash, \";\" or white space can be read two ways")
	}
	path, query, _ := strings.Cut(rest, "?")
	d := EgressDestination{Host: host}
	if path != "" {
		path = strings.TrimSuffix(path, "/")
		for _, seg := range strings.Split(path, "/")[1:] {
			if seg == "" || seg == "." || seg == ".." {
				return fail("the path has an empty or dot segment")
			}
		}
		d.Path = path
	}
	if query != "" {
		if strings.Contains(query, "+") {
			return fail(`"+" in a query is a space to some servers and a plus to others`)
		}
		d.Query = map[string]string{}
		for _, pair := range strings.Split(query, "&") {
			k, v, ok := strings.Cut(pair, "=")
			if !ok || k == "" || v == "" {
				return fail("the query must be key=value pairs")
			}
			if _, dup := d.Query[k]; dup {
				return fail("the query names " + k + " twice")
			}
			d.Query[k] = v
		}
	}
	return d, nil
}
