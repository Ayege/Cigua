package v1alpha1

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ayege/cigua/internal/commalist"
)

// DefaultPolicyNamespace is where SecurityProfiles, GatewayPolicies,
// AgentPolicies, AgentQuarantines and ResponsePlaybooks count when no policy
// namespaces are configured: the namespace the chart installs into by
// default (ADR-0047).
const DefaultPolicyNamespace = "cigua-system"

// PolicyNamespaces returns the namespaces whose SecurityProfiles,
// GatewayPolicies, AgentPolicies, AgentQuarantines and ResponsePlaybooks
// count (ADR-0047, B28): the names in configured, each a comma-separated
// list, trimmed, without empty or repeated names; fallback when there are
// none. The operator, the console and `cigua posture --cluster` read the
// policy kinds only from these, so posture never counts a policy the guard
// ignores (B217). The operator reads its campaign namespaces
// (-campaign-namespaces, ADR-0051) the same way.
func PolicyNamespaces(fallback string, configured ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, list := range configured {
		for _, ns := range commalist.Split(list) {
			if !seen[ns] {
				seen[ns] = true
				out = append(out, ns)
			}
		}
	}
	if len(out) == 0 {
		out = []string{fallback}
	}
	return out
}

// ListInNamespaces lists one kind from each of namespaces, in order; items
// returns a list's items. A namespace must be named: an empty name would
// list every namespace.
func ListInNamespaces[L any, PL interface {
	*L
	client.ObjectList
}, I any](ctx context.Context, c client.Reader, namespaces []string, items func(*L) []I) ([]I, error) {
	var out []I
	for _, ns := range namespaces {
		if ns == "" {
			continue
		}
		l := PL(new(L))
		if err := c.List(ctx, l, client.InNamespace(ns)); err != nil {
			return nil, err
		}
		out = append(out, items((*L)(l))...)
	}
	return out, nil
}
