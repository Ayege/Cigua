package k8s

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// DefaultPolicyNamespace is where Cigua policy objects count when no policy
// namespaces are configured: the namespace the chart installs into.
const DefaultPolicyNamespace = "cigua-system"

// policyNamespaces are the namespaces whose SecurityProfiles,
// GatewayPolicies, AgentPolicies and AgentQuarantines count (B193,
// ADR-0047): the configured ones, else fallback. Objects elsewhere are
// ignored, so a tenant who may create them in their own namespace cannot
// change decisions or quarantine pods for anyone.
func policyNamespaces(configured []string, fallback string) []string {
	var out []string
	for _, ns := range configured {
		if ns != "" {
			out = append(out, ns)
		}
	}
	if len(out) == 0 {
		out = []string{fallback}
	}
	return out
}

// inNamespaces lists one kind from each namespace; items returns a list's
// items.
func inNamespaces[L any, PL interface {
	*L
	client.ObjectList
}, I any](ctx context.Context, c client.Reader, namespaces []string, items func(*L) []I) ([]I, error) {
	var out []I
	for _, ns := range namespaces {
		l := PL(new(L))
		if err := c.List(ctx, l, client.InNamespace(ns)); err != nil {
			return nil, err
		}
		out = append(out, items((*L)(l))...)
	}
	return out, nil
}
