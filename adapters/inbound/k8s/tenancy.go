package k8s

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ayege/cigua/api/v1alpha1"
)

// DefaultPolicyNamespace is where Cigua policy objects count when no policy
// namespaces are configured: the namespace the chart installs into.
const DefaultPolicyNamespace = v1alpha1.DefaultPolicyNamespace

// policyNamespaces are the namespaces whose SecurityProfiles,
// GatewayPolicies, AgentPolicies and AgentQuarantines count (B193,
// ADR-0047): the configured ones, else fallback. Objects elsewhere are
// ignored, so a tenant who may create them in their own namespace cannot
// change decisions or quarantine pods for anyone.
func policyNamespaces(configured []string, fallback string) []string {
	return v1alpha1.PolicyNamespaces(fallback, configured...)
}

// inNamespaces lists one kind from each namespace; items returns a list's
// items.
func inNamespaces[L any, PL interface {
	*L
	client.ObjectList
}, I any](ctx context.Context, c client.Reader, namespaces []string, items func(*L) []I) ([]I, error) {
	return v1alpha1.ListInNamespaces[L, PL](ctx, c, namespaces, items)
}
