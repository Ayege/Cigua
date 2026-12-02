package httpapi

import (
	"context"
	"crypto/subtle"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/thureon/thureon/core/domain"
)

// Principal is an authenticated caller of the Scan API.
type Principal struct {
	// Name identifies the caller in audit records and as the approver.
	Name  string
	Token string
	// Agents limits the agent identities this caller may act for (glob with
	// "*"). Empty: any identity. The Scan API takes the agent identity from
	// the request body, so without this an application key can speak for
	// every agent.
	Agents string
	// Approver may decide human approvals. Application keys cannot, so an
	// agent's own credential never approves the agent's own action.
	Approver bool
}

// ParsePrincipals reads comma-separated key lists (THUREON_API_KEYS and
// THUREON_APPROVER_KEYS). Each entry is "token", "name=token" or
// "name=token@spiffe://trust.domain/agents/*". Unnamed keys are called
// key-1, key-2, ... (approver-1, ...).
func ParsePrincipals(apiKeys, approverKeys string) []Principal {
	var out []Principal
	add := func(list, prefix string, approver bool) {
		n := 0
		for _, e := range strings.Split(list, ",") {
			if e = strings.TrimSpace(e); e == "" {
				continue
			}
			n++
			p := Principal{Name: prefix + "-" + strconv.Itoa(n), Token: e, Approver: approver}
			if name, tok, ok := strings.Cut(e, "="); ok && name != "" && !strings.ContainsAny(name, "@/ ") {
				p.Name, p.Token = name, tok
			}
			if i := strings.LastIndex(p.Token, "@spiffe://"); i > 0 {
				p.Token, p.Agents = p.Token[:i], p.Token[i+1:]
			}
			if p.Token != "" {
				out = append(out, p)
			}
		}
	}
	add(apiKeys, "key", false)
	add(approverKeys, "approver", true)
	return out
}

// IsLoopback reports whether a listen address only accepts local connections.
func IsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type principalKey struct{}

func principalOf(r *http.Request) (Principal, bool) {
	p, ok := r.Context().Value(principalKey{}).(Principal)
	return p, ok
}

// authenticate resolves the bearer token to a principal in constant time.
func (a *API) authenticate(r *http.Request) (Principal, bool) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	var found Principal
	ok := false
	for _, p := range a.principals() {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(p.Token)) == 1 {
			found, ok = p, true
		}
	}
	return found, ok
}

func (a *API) principals() []Principal {
	if len(a.Principals) > 0 || len(a.APIKeys) == 0 {
		return a.Principals
	}
	return ParsePrincipals(strings.Join(a.APIKeys, ","), "")
}

func withPrincipal(r *http.Request, p Principal) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), principalKey{}, p))
}

// mayActFor reports whether the caller may use agent as the acting identity.
func mayActFor(r *http.Request, agent string) bool {
	p, ok := principalOf(r)
	return !ok || p.Agents == "" || domain.GlobMatch(p.Agents, agent)
}
