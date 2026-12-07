package extproc

import (
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/core/app"
)

// sessionSources reads the session ids a request offers (ADR-0044). It is
// the one place the ext_proc path reads them: the framework hook's signed
// claim (x-cigua-session-claim), the gateway's session header (only when
// SessionHeader names one), and the client's own x-cigua-session and
// x-cigua-parent-session. guard.Engine.Session decides which counts.
func (s *Server) sessionSources(hm *corev3.HeaderMap) app.SessionSources {
	in := app.SessionSources{Claim: header(hm, guard.SessionClaimHeader), Client: header(hm, guard.ClientSessionHeader),
		ParentClient: header(hm, guard.ClientParentHeader)}
	if s.SessionHeader != "" {
		in.Gateway = header(hm, s.SessionHeader)
	}
	return in
}

// sessionClaimRemoval returns the claim header to remove from the forwarded
// request: it is meant for the guard, not the upstream.
func sessionClaimRemoval(hm *corev3.HeaderMap) []string {
	if header(hm, guard.SessionClaimHeader) == "" {
		return nil
	}
	return []string{strings.ToLower(guard.SessionClaimHeader)}
}
