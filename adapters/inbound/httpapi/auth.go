package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/commalist"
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
	// Query keys may only search findings and decisions (read only).
	Query bool
	// Task binds every call of this key to one task: it is the session id
	// of the agent's calls, which the caller cannot then choose (ADR-0044).
	// Written after the agent pattern: name=token@spiffe://...#task.
	Task    string
	taskSet bool // a "#" was written, so CheckPrincipals checks Task
}

// principal kinds, in the order ParsePrincipals reads them.
type keyKind int

const (
	appKey keyKind = iota
	approverKey
	queryKey
)

// ParsePrincipals reads comma-separated key lists (CIGUA_API_KEYS,
// CIGUA_APPROVER_KEYS and, optionally, CIGUA_QUERY_KEYS). Each entry is "token", "name=token" or
// "name=token@spiffe://trust.domain/agents/*", optionally followed by
// "#task" to bind the key to one task (a SPIFFE id has no fragment, so "#"
// cannot be part of the pattern). Unnamed keys are called key-1, key-2, ...
// (approver-1, ...).
func ParsePrincipals(apiKeys, approverKeys string, queryKeys ...string) []Principal {
	var out []Principal
	add := func(list, prefix string, kind keyKind) {
		n := 0
		for _, e := range commalist.Split(list) {
			n++
			p := Principal{Name: prefix + "-" + strconv.Itoa(n), Token: e, Approver: kind == approverKey, Query: kind == queryKey}
			if name, tok, ok := strings.Cut(e, "="); ok && name != "" && !strings.ContainsAny(name, "@/ ") {
				p.Name, p.Token = name, tok
			}
			if i := strings.LastIndex(p.Token, "@spiffe://"); i > 0 {
				p.Token, p.Agents = p.Token[:i], p.Token[i+1:]
				if j := strings.Index(p.Agents, "#"); j >= 0 {
					p.Agents, p.Task, p.taskSet = p.Agents[:j], p.Agents[j+1:], true
				}
			}
			if p.Token != "" {
				out = append(out, p)
			}
		}
	}
	add(apiKeys, "key", appKey)
	add(approverKeys, "approver", approverKey)
	for _, q := range queryKeys { // CIGUA_QUERY_KEYS
		add(q, "query", queryKey)
	}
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

// CheckPrincipals refuses key lists that make a caller ambiguous: a token
// listed twice (as an application and an approver key, say) would resolve to
// one of its principals by list order, so an agent's own key could approve.
// Binaries call it at start and exit on error.
func CheckPrincipals(ps []Principal) error {
	seen := make(map[[sha256.Size]byte]string, len(ps))
	for _, p := range ps {
		if p.taskSet {
			if err := app.ValidSessionID(p.Task); err != nil {
				return fmt.Errorf("API key %q: task binding: %w", p.Name, err)
			}
		}
		d := sha256.Sum256([]byte(p.Token))
		if prev, dup := seen[d]; dup {
			return fmt.Errorf("API keys %q and %q have the same token: give each principal its own key", prev, p.Name)
		}
		seen[d] = p.Name
	}
	return nil
}

// authenticate resolves the bearer token to a principal in constant time.
// Tokens are compared as SHA-256 digests, so the comparison does not reveal
// a token's length either.
func (a *API) authenticate(r *http.Request) (Principal, bool) {
	tok := sha256.Sum256([]byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
	var found Principal
	ok := false
	for _, p := range a.principals() {
		d := sha256.Sum256([]byte(p.Token))
		if subtle.ConstantTimeCompare(tok[:], d[:]) == 1 {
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
// A key bound to agents acts only for valid SPIFFE ids its pattern matches
// (B192).
func mayActFor(r *http.Request, agent string) bool {
	p, ok := principalOf(r)
	return !ok || p.Agents == "" || domain.AgentMatches(p.Agents, agent)
}

// actingAgent is the agent a call acts for: the one it names or, when it
// names none, the identity of a key bound to one literal identity, which
// may act for no other (ADR-0016 decision 2). A key bound to a pattern names
// no single identity, so the call keeps its empty agent.
func actingAgent(r *http.Request, named string) string {
	if p, _ := principalOf(r); named == "" && p.Agents != "" && !strings.Contains(p.Agents, "*") {
		return p.Agents
	}
	return named
}
