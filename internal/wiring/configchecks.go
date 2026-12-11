package wiring

import (
	"fmt"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

// ConfigChecks are the checks the guard runs on each object when it loads
// its config directory (loadSnapshot). The operator runs the same checks
// before it renders an object into the guard ConfigMap (B194): an invalid
// object is then left out with an event, where before every guard refused
// the whole config and stopped taking updates. It implements
// k8s.GuardChecks.
type ConfigChecks struct{}

// SecurityProfile checks a profile as loadSnapshot converts it.
func (ConfigChecks) SecurityProfile(p *v1alpha1.SecurityProfile) error {
	_, err := profileOf(p)
	return err
}

// GatewayPolicy checks the profile reference against profiles (the names
// being loaded) and compiles mcpAuth.
func (ConfigChecks) GatewayPolicy(gp *v1alpha1.GatewayPolicy, profiles map[string]bool) error {
	if err := profileRef(gp, func(name string) bool { return profiles[name] }); err != nil {
		return err
	}
	_, err := mcpAuthOf(gp)
	return err
}

// AgentPolicy checks an AgentPolicy as loadSnapshot converts it.
func (ConfigChecks) AgentPolicy(ap *v1alpha1.AgentPolicy) error {
	_, err := agentPolicyOf(ap)
	return err
}

// AgentQuarantine checks the agent id and the until time.
func (ConfigChecks) AgentQuarantine(q *v1alpha1.AgentQuarantine) error {
	_, err := quarantineOf(q)
	return err
}

// ResponsePlaybook checks a playbook as loadSnapshot converts it.
func (ConfigChecks) ResponsePlaybook(p *v1alpha1.ResponsePlaybook) error {
	_, err := playbookOf(p)
	return err
}

func profileOf(p *v1alpha1.SecurityProfile) (domain.Profile, error) {
	dp, err := p.ToDomain()
	if err != nil {
		return dp, fmt.Errorf("profile %s: %w", p.Name, err)
	}
	return dp, nil
}

func agentPolicyOf(ap *v1alpha1.AgentPolicy) (domain.AgentPolicy, error) {
	dp, err := ap.ToDomain()
	if err != nil {
		return dp, fmt.Errorf("agentpolicy %s: %w", ap.Name, err)
	}
	return dp, nil
}

// profileRef refuses a GatewayPolicy that names a profile known does not.
func profileRef(gp *v1alpha1.GatewayPolicy, known func(string) bool) error {
	if gp.Spec.Profile != "" && !known(gp.Spec.Profile) {
		return fmt.Errorf("gatewaypolicy %s references unknown profile %q", gp.Name, gp.Spec.Profile)
	}
	return nil
}

// mcpAuthOf compiles a GatewayPolicy's mcpAuth; nil when it has none.
func mcpAuthOf(gp *v1alpha1.GatewayPolicy) (*guard.MCPAuthPolicy, error) {
	a := gp.Spec.MCPAuth
	if a == nil {
		return nil, nil
	}
	pol := &guard.MCPAuthPolicy{Resource: a.Resource, AuthorizationServers: a.AuthorizationServers,
		RequiredScopes: a.RequiredScopes, KeepToken: a.KeepToken, RequireATJWT: a.RequireAtJWT}
	for _, is := range a.Issuers {
		pol.Issuers = append(pol.Issuers, guard.MCPIssuer{Issuer: is.Issuer, JWKS: []byte(is.JWKS)})
	}
	if err := pol.Compile(); err != nil {
		return nil, fmt.Errorf("gatewaypolicy %s: %w", gp.Name, err)
	}
	return pol, nil
}

// playbookOf converts a ResponsePlaybook: valid and bounded
// (domain.Playbook.Validate), and every detection it names is in the
// catalog, since a playbook on an unknown id would never run.
func playbookOf(p *v1alpha1.ResponsePlaybook) (domain.Playbook, error) {
	dp, err := p.ToDomain()
	if err != nil {
		return dp, err
	}
	cat := catalog.Default()
	for _, id := range dp.Detections {
		if _, ok := cat.Lookup(id); !ok {
			return dp, fmt.Errorf("responseplaybook %s: detection %s is not in the catalog", p.Name, id)
		}
	}
	return dp, nil
}

// quarantineOf converts an AgentQuarantine: one valid SPIFFE id (B192) and
// an RFC 3339 until, when set.
func quarantineOf(q *v1alpha1.AgentQuarantine) (domain.Quarantine, error) {
	e := domain.Quarantine{Agent: q.Spec.Agent, Reason: q.Spec.Reason, By: "AgentQuarantine " + q.Name, Source: "crd"}
	if err := domain.ValidateSPIFFEID(q.Spec.Agent); err != nil {
		return e, fmt.Errorf("agentquarantine %s: spec.agent: %w", q.Name, err)
	}
	if q.Spec.Until != "" {
		t, err := time.Parse(time.RFC3339, q.Spec.Until)
		if err != nil {
			return e, fmt.Errorf("agentquarantine %s: until must be RFC 3339", q.Name)
		}
		e.Until = t
	}
	return e, nil
}
