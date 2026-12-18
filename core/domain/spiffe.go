package domain

import (
	"errors"
	"fmt"
	"strings"
)

// SPIFFE id limits from the SPIFFE ID standard (spiffe/spiffe
// standards/SPIFFE-ID.md, section 2.3): an id of at most 2048 bytes and a
// trust domain of at most 255 bytes.
const (
	MaxSPIFFEIDLength     = 2048
	maxTrustDomainLength  = 255
	spiffeScheme          = "spiffe://"
	spiffeGlob            = "*"
	trustDomainCharacters = "lower-case letters, digits, '.', '-' and '_'"
	pathCharacters        = "letters, digits, '.', '-' and '_'"
)

// ValidateSPIFFEID returns nil when id is a SPIFFE id as the SPIFFE ID
// standard defines it (sections 2, 2.1, 2.2): the scheme "spiffe://" in
// lower case; a non-empty trust domain of [a-z0-9.-_] with no userinfo or
// port; an optional path whose segments are [a-zA-Z0-9.-_], with no empty,
// "." or ".." segment and no trailing "/"; no percent-encoding, query or
// fragment (none of their characters is allowed). B192: an id that differs
// only in case, dot segments or encoding must not match a policy written
// for another id.
func ValidateSPIFFEID(id string) error {
	if id == "" {
		return errors.New("empty SPIFFE id")
	}
	if len(id) > MaxSPIFFEIDLength {
		return fmt.Errorf("SPIFFE id longer than %d bytes", MaxSPIFFEIDLength)
	}
	rest, ok := strings.CutPrefix(id, spiffeScheme)
	if !ok {
		return fmt.Errorf("SPIFFE id %q must start with %q (lower case)", id, spiffeScheme)
	}
	td, path, hasPath := strings.Cut(rest, "/")
	if td == "" {
		return fmt.Errorf("SPIFFE id %q has no trust domain", id)
	}
	if len(td) > maxTrustDomainLength {
		return fmt.Errorf("SPIFFE id %q: trust domain longer than %d bytes", id, maxTrustDomainLength)
	}
	for i := 0; i < len(td); i++ {
		if !trustDomainChar(td[i]) {
			return fmt.Errorf("SPIFFE id %q: the trust domain may hold only %s", id, trustDomainCharacters)
		}
	}
	if !hasPath {
		return nil
	}
	for _, seg := range strings.Split(path, "/") {
		switch seg {
		case "":
			return fmt.Errorf("SPIFFE id %q: empty path segment or trailing '/'", id)
		case ".", "..":
			return fmt.Errorf("SPIFFE id %q: path segment %q is not allowed", id, seg)
		}
		for i := 0; i < len(seg); i++ {
			if !pathChar(seg[i]) {
				return fmt.Errorf("SPIFFE id %q: path segments may hold only %s", id, pathCharacters)
			}
		}
	}
	return nil
}

// ValidSPIFFEID reports whether id is a SPIFFE id (ValidateSPIFFEID).
func ValidSPIFFEID(id string) bool { return ValidateSPIFFEID(id) == nil }

// ValidateSPIFFEPattern returns nil when p is an identity pattern an
// AgentPolicy accepts (agents, allowedPeers): a SPIFFE id, "*", "spiffe://*",
// or a SPIFFE id followed by "*" or "/*". A glob is allowed only as the last
// character, so a pattern cannot reach across path segments, and Rego glob
// syntax ("?", "[...]", "{...}") is refused with the other characters a
// SPIFFE id cannot hold.
func ValidateSPIFFEPattern(p string) error {
	if p == "" {
		return errors.New("empty identity pattern")
	}
	if len(p) > MaxSPIFFEIDLength {
		return fmt.Errorf("identity pattern longer than %d bytes", MaxSPIFFEIDLength)
	}
	prefix, glob := strings.CutSuffix(p, spiffeGlob)
	if strings.Contains(prefix, spiffeGlob) {
		return fmt.Errorf("identity pattern %q: '*' is allowed only as the last character", p)
	}
	if !glob {
		return ValidateSPIFFEID(p)
	}
	if prefix == "" || prefix == spiffeScheme {
		return nil
	}
	if err := ValidateSPIFFEID(strings.TrimSuffix(prefix, "/")); err != nil {
		return fmt.Errorf("identity pattern %q: %w", p, err)
	}
	return nil
}

// ValidateTrustDomainPattern returns nil when p is an identity pattern
// (ValidateSPIFFEPattern) that stays within one trust domain: not "*" or
// "spiffe://*", and a glob only after the trust domain and a '/', so
// "spiffe://acme*", every trust domain whose name starts with acme, is
// refused. AgentPolicy a2a.delegates takes these (ADR-0048 amendment 3): a
// policy must not hand its A2A tasks to every identity.
func ValidateTrustDomainPattern(p string) error {
	if err := ValidateSPIFFEPattern(p); err != nil {
		return err
	}
	prefix, glob := strings.CutSuffix(p, spiffeGlob)
	if glob && !strings.Contains(strings.TrimPrefix(prefix, spiffeScheme), "/") {
		return fmt.Errorf("identity pattern %q reaches beyond one trust domain: name the trust domain and a '/' before the '*'", p)
	}
	return nil
}

// PatternSpansTrustDomains reports whether the identity pattern p can match
// identities of more than one trust domain: "*", "spiffe://*", or a glob
// inside the trust domain's name ("spiffe://acme*"). The patterns an
// AgentPolicy's allowedPeers take can (ValidateSPIFFEPattern); delegates
// cannot (ValidateTrustDomainPattern). The first '*' decides, as GlobMatch
// reads it, so a pattern built by hand with several is judged too.
func PatternSpansTrustDomains(p string) bool {
	i := strings.Index(p, spiffeGlob)
	if i < 0 {
		return false
	}
	if strings.HasPrefix(spiffeScheme, p[:i]) {
		return true // "*", "spiffe://*", "spi*"
	}
	rest, ok := strings.CutPrefix(p[:i], spiffeScheme)
	return ok && !strings.Contains(rest, "/")
}

// PatternIsWholeTrustDomain reports whether p matches every workload
// identity of one trust domain: "spiffe://acme.dev/*", or a glob no deeper
// than the "ns/" of the Kubernetes layout (spiffe://<td>/ns/<namespace>/sa/
// <account>, which SPIRE and Cigua's own ids use): "spiffe://acme.dev/ns/*",
// "spiffe://acme.dev/ns*" and "spiffe://acme.dev/n*" reach every namespace.
// That is as wide as a pattern within one trust domain
// (ValidateTrustDomainPattern) gets. As in PatternSpansTrustDomains, the
// first '*' decides.
func PatternIsWholeTrustDomain(p string) bool {
	i := strings.Index(p, spiffeGlob)
	if i < 0 {
		return false
	}
	rest, ok := strings.CutPrefix(p[:i], spiffeScheme)
	td, path, hasPath := strings.Cut(rest, "/")
	return ok && td != "" && hasPath && strings.HasPrefix("ns/", path)
}

// AgentMatches reports whether pattern matches id, an agent identity. An
// identity that is not a valid SPIFFE id matches no pattern, not even "*"
// (B192): an empty, mixed-case, dot-segment or percent-encoded identity
// never takes another identity's policy.
func AgentMatches(pattern, id string) bool {
	return ValidSPIFFEID(id) && GlobMatch(pattern, id)
}

// AgentMatchesAny reports whether any of patterns matches id (AgentMatches).
// No patterns match nothing.
func AgentMatchesAny(patterns []string, id string) bool {
	if !ValidSPIFFEID(id) {
		return false
	}
	for _, p := range patterns {
		if GlobMatch(p, id) {
			return true
		}
	}
	return false
}

func trustDomainChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_'
}

func pathChar(c byte) bool {
	return trustDomainChar(c) || c >= 'A' && c <= 'Z'
}
