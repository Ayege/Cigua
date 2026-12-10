package k8s

import (
	"context"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// PolicyReviewer gathers what the policy review rates (ADR-0018), with the
// code `cigua coverage` runs: the coverage input of a configuration without
// its profile, and the configuration in domain form for the protection
// review. internal/wiring.CoverageFiles implements it.
type PolicyReviewer interface {
	Inputs(ctx context.Context, b *v1alpha1.Bundle) (app.CoverageInput, app.ProtectionConfig, error)
}

// reviewPolicies rates the policy objects in the policy namespaces (B308,
// ADR-0018 item 3): the coverage of each SecurityProfile that loads, and of
// the built-in profile when none named default does (the guard then falls
// back to it), and the settings that weaken protection. Each finding is
// placed on the object it is about, so it lands in that namespace's
// PolicyReport; the built-in profile has no object, so its findings land in
// the ClusterPolicyReport.
func (l *InventoryLoop) reviewPolicies(ctx context.Context) ([]domain.Finding, error) {
	b, err := l.policyBundle(ctx)
	if err != nil {
		return nil, err
	}
	in, protection, err := l.Policies.Inputs(ctx, b)
	if err != nil {
		return nil, err
	}
	ns := map[string]string{} // kind/name -> namespace of the object
	for _, p := range b.Profiles {
		ns["SecurityProfile/"+p.Name] = p.Namespace
	}
	for _, p := range b.AgentPolicies {
		ns["AgentPolicy/"+p.Name] = p.Namespace
	}
	for _, p := range b.GatewayPolicies {
		ns["GatewayPolicy/"+p.Name] = p.Namespace
	}
	locate := func(kind, name string) string {
		if n, ok := ns[kind+"/"+name]; ok {
			return n + "/" + strings.ToLower(kind) + "/" + name
		}
		return ""
	}
	profiles := protection.Profiles
	if !slices.ContainsFunc(profiles, func(p domain.Profile) bool { return p.Name == "default" }) {
		profiles = append(slices.Clone(profiles), domain.DefaultProfile())
	}
	var out []domain.Finding
	for _, p := range profiles {
		in.Profile = p
		for _, f := range app.ComputeCoverage(in).Findings {
			// `cigua coverage` rates one profile; here each finding names it.
			f.Message = "SecurityProfile " + p.Name + ": " + f.Message
			f.Resource.Location = locate("SecurityProfile", p.Name)
			out = append(out, f)
		}
	}
	for _, f := range app.ReviewConfig(protection) {
		f.Resource.Location = locate(f.Resource.Kind, f.Resource.Name)
		out = append(out, f)
	}
	return out, nil
}

// policyBundle reads the configuration the guards load: the SecurityProfiles,
// GatewayPolicies and AgentPolicies in the policy namespaces, and the
// ScanPolicies that Kyverno enforces (Ready): one that nothing enforces is
// no deterministic control (T230).
func (l *InventoryLoop) policyBundle(ctx context.Context) (*v1alpha1.Bundle, error) {
	nss := policyNamespaces(l.PolicyNamespaces, l.Fallback)
	b := &v1alpha1.Bundle{Profiles: map[string]*v1alpha1.SecurityProfile{}}
	profiles, err := inNamespaces(ctx, l.Client, nss, func(l *v1alpha1.SecurityProfileList) []v1alpha1.SecurityProfile { return l.Items })
	if err != nil {
		return nil, err
	}
	for i := range profiles {
		b.Profiles[profiles[i].Name] = &profiles[i]
	}
	gws, err := inNamespaces(ctx, l.Client, nss, func(l *v1alpha1.GatewayPolicyList) []v1alpha1.GatewayPolicy { return l.Items })
	if err != nil {
		return nil, err
	}
	b.GatewayPolicies = pointers(gws)
	aps, err := inNamespaces(ctx, l.Client, nss, func(l *v1alpha1.AgentPolicyList) []v1alpha1.AgentPolicy { return l.Items })
	if err != nil {
		return nil, err
	}
	b.AgentPolicies = pointers(aps)
	var sps v1alpha1.ScanPolicyList
	if err := l.Client.List(ctx, &sps); err != nil {
		return nil, err
	}
	for i := range sps.Items {
		if meta.IsStatusConditionTrue(sps.Items[i].Status.Conditions, "Ready") {
			b.ScanPolicies = append(b.ScanPolicies, &sps.Items[i])
		}
	}
	return b, nil
}

func pointers[T any](items []T) []*T {
	out := make([]*T, len(items))
	for i := range items {
		out[i] = &items[i]
	}
	return out
}
