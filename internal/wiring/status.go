package wiring

import (
	"time"

	"github.com/ayege/cigua/adapters/inbound/httpapi"
)

// deployedFacts are the facts of the deployment status that BuildGuard
// learns once (ADR-0074).
type deployedFacts struct {
	pluginTLS, pluginsPinned bool
	sessionKeys              bool
}

// Status fills s with what the guard holds of its deployment status (GET
// /v1/status, ADR-0074): the version, the policy in effect, the plugin
// transport, the stores, the default profile in force, the bindings and
// whether session keys loaded. The caller sets what only it knows (the
// ext_proc listener, the identity and session headers, response
// inspection, the broker). No path or file name is copied: a bundle is
// reported by its position, and a refused reload by its reason code.
func (g *Guard) Status(s httpapi.DeploymentStatus) httpapi.DeploymentStatus {
	o := g.opts
	s.Version = o.Version
	s.Identity.SessionKeysLoaded = g.deployed.sessionKeys
	s.Plugins = httpapi.PluginsStatus{TLS: g.deployed.pluginTLS, IdentitiesPinned: g.deployed.pluginsPinned}
	s.State, s.FlowStore = "memory", "memory"
	if o.Shared != nil {
		s.State = "kubernetes"
	}
	if o.FlowStores != nil {
		s.FlowStore = "jetstream"
	}
	s.DefaultProfile = g.snap.Load().def.Name
	s.ReasoningBind, s.A2ABind, s.RequireAgentPolicy = !o.NoReasoningBinding, !o.NoA2ABinding, o.RequireAgentPolicy

	st := g.PolicyStatus()
	s.Policy = httpapi.PolicyStatus{AllowUnsigned: st.AllowUnsigned, Bundles: make([]httpapi.PolicyBundleStatus, 0, len(st.Bundles))}
	for _, b := range st.Bundles {
		bs := httpapi.PolicyBundleStatus{Signed: b.Signed}
		if b.Signed {
			at := b.SignedAt.UTC()
			bs.Signer, bs.Digest, bs.SignedAt = b.Signer, b.Digest, &at
		}
		s.Policy.Bundles = append(s.Policy.Bundles, bs)
	}
	if st.LastReason != "" {
		s.Policy.LastRejected = &httpapi.PolicyRejection{Reason: st.LastReason, At: st.LastErrorAt.UTC().Truncate(time.Second)}
	}
	return s
}
