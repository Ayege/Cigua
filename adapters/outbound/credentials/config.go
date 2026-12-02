package credentials

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"

	"github.com/thureon/thureon/core/app"
	"github.com/thureon/thureon/core/ports"
)

// Config is the thureon-broker configuration file. Secret values are never
// inline: they come from Kubernetes Secrets, files or JWT-SVIDs.
type Config struct {
	MaxTTL        Duration `json:"maxTTL,omitempty"`
	RatePerMinute int      `json:"ratePerMinute,omitempty"`
	// JWTSVID locates the broker's own JWT-SVID(s) for cloud federation and
	// RFC 8693 actor tokens.
	JWTSVID struct {
		Path string `json:"path,omitempty"`
		Dir  string `json:"dir,omitempty"`
	} `json:"jwtSVID,omitempty"`
	// Grants say which agents may obtain credentials for which audiences.
	// Until AgentPolicy grants (17.5) are wired, they are the grant check;
	// with none, every request is denied (SEC-01).
	Grants  []Grant  `json:"grants,omitempty"`
	Sources []Source `json:"sources"`
}

// Grant allows agents (SPIFFE id patterns, trailing "*") to obtain
// credentials for audiences, optionally only for some tools.
type Grant struct {
	Agents    []string `json:"agents"`
	Audiences []string `json:"audiences"`
	Tools     []string `json:"tools,omitempty"`
}

// Source configures one credential source for one audience.
type Source struct {
	Audience         string            `json:"audience"`
	Type             string            `json:"type"` // kubernetesSecret | tokenExchange | awsWebIdentity | gcpWorkloadIdentity | azureFederated
	KubernetesSecret *SecretSource     `json:"kubernetesSecret,omitempty"`
	TokenExchange    *TokenExchangeSrc `json:"tokenExchange,omitempty"`
	AWS              *AWSSource        `json:"aws,omitempty"`
	GCP              *GCPSource        `json:"gcp,omitempty"`
	Azure            *AzureSource      `json:"azure,omitempty"`
}

// SecretSource configures KubernetesSecret.
type SecretSource struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Key       string `json:"key"`
	Header    string `json:"header,omitempty"`
	Prefix    string `json:"prefix,omitempty"`
}

// TokenExchangeSrc configures TokenExchange. The client secret is read from
// a file.
type TokenExchangeSrc struct {
	Endpoint         string   `json:"endpoint"`
	ClientID         string   `json:"clientID,omitempty"`
	ClientSecretFile string   `json:"clientSecretFile,omitempty"`
	Audience         string   `json:"audience,omitempty"`
	Resource         string   `json:"resource,omitempty"`
	Scopes           []string `json:"scopes,omitempty"`
	ActorToken       bool     `json:"actorToken,omitempty"` // send the broker's JWT-SVID as actor_token
}

// AWSSource configures AWSWebIdentity.
type AWSSource struct {
	Endpoint    string `json:"endpoint,omitempty"`
	RoleARN     string `json:"roleARN"`
	Region      string `json:"region,omitempty"`
	JWTAudience string `json:"jwtAudience,omitempty"`
}

// GCPSource configures GCPWorkloadIdentity.
type GCPSource struct {
	STSEndpoint    string   `json:"stsEndpoint,omitempty"`
	IAMEndpoint    string   `json:"iamEndpoint,omitempty"`
	Audience       string   `json:"audience"`
	ServiceAccount string   `json:"serviceAccount,omitempty"`
	Scopes         []string `json:"scopes,omitempty"`
}

// AzureSource configures AzureFederated.
type AzureSource struct {
	Authority   string `json:"authority,omitempty"`
	TenantID    string `json:"tenantID"`
	ClientID    string `json:"clientID"`
	Scope       string `json:"scope"`
	JWTAudience string `json:"jwtAudience,omitempty"`
}

// Duration is a time.Duration written as "15m" in YAML.
type Duration time.Duration

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// LoadConfig reads and validates a broker configuration file.
func LoadConfig(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path) // #nosec G304 -- operator-configured path
	if err != nil {
		return c, err
	}
	if err := yaml.UnmarshalStrict(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	seen := map[string]bool{}
	for i, s := range c.Sources {
		if s.Audience == "" || s.Type == "" {
			return c, fmt.Errorf("%s: source %d needs audience and type", path, i)
		}
		if seen[s.Audience] {
			return c, fmt.Errorf("%s: two sources for audience %q", path, s.Audience)
		}
		seen[s.Audience] = true
	}
	return c, nil
}

// Deps are the runtime dependencies sources may need.
type Deps struct {
	Kube       kubernetes.Interface // for kubernetesSecret sources
	HTTPClient *http.Client
}

// Build turns the configuration into per-audience sources.
func (c Config) Build(d Deps) (map[string]ports.CredentialBroker, error) {
	jwt := FileJWTSource{Path: c.JWTSVID.Path, Dir: c.JWTSVID.Dir}
	out := map[string]ports.CredentialBroker{}
	for _, s := range c.Sources {
		var b ports.CredentialBroker
		switch {
		case s.Type == "kubernetesSecret" && s.KubernetesSecret != nil:
			if d.Kube == nil {
				return nil, fmt.Errorf("source %q: no Kubernetes client", s.Audience)
			}
			k := s.KubernetesSecret
			b = &KubernetesSecret{Client: d.Kube, Namespace: k.Namespace, Name: k.Name, Key: k.Key, Header: k.Header, Prefix: k.Prefix}
		case s.Type == "tokenExchange" && s.TokenExchange != nil:
			t := s.TokenExchange
			te := &TokenExchange{Endpoint: t.Endpoint, ClientID: t.ClientID, Audience: t.Audience, Resource: t.Resource, Scopes: t.Scopes, HTTPClient: d.HTTPClient}
			if t.ClientSecretFile != "" {
				sec, err := os.ReadFile(t.ClientSecretFile)
				if err != nil {
					return nil, fmt.Errorf("source %q: client secret: %w", s.Audience, err)
				}
				te.Secret = strings.TrimSpace(string(sec))
			}
			if t.ActorToken {
				te.Actor = jwt
			}
			b = te
		case s.Type == "awsWebIdentity" && s.AWS != nil:
			a := s.AWS
			b = &AWSWebIdentity{Endpoint: a.Endpoint, RoleARN: a.RoleARN, Region: a.Region, JWTAudience: a.JWTAudience, JWT: jwt, HTTPClient: d.HTTPClient}
		case s.Type == "gcpWorkloadIdentity" && s.GCP != nil:
			g := s.GCP
			b = &GCPWorkloadIdentity{STSEndpoint: g.STSEndpoint, IAMEndpoint: g.IAMEndpoint, Audience: g.Audience, ServiceAccount: g.ServiceAccount, Scopes: g.Scopes, JWT: jwt, HTTPClient: d.HTTPClient}
		case s.Type == "azureFederated" && s.Azure != nil:
			a := s.Azure
			b = &AzureFederated{Authority: a.Authority, TenantID: a.TenantID, ClientID: a.ClientID, Scope: a.Scope, JWTAudience: a.JWTAudience, JWT: jwt, HTTPClient: d.HTTPClient}
		default:
			return nil, fmt.Errorf("source %q: type %q without its settings block", s.Audience, s.Type)
		}
		out[s.Audience] = b
	}
	return out, nil
}

// GrantCheck returns the grant check for the configured grants. With no
// grants, every request is denied.
func (c Config) GrantCheck() app.GrantCheck {
	grants := c.Grants
	return func(_ context.Context, r ports.MintRequest) error {
		for _, g := range grants {
			if MatchID(g.Agents, r.Agent) && contains(g.Audiences, r.Audience) && (len(g.Tools) == 0 || MatchID(g.Tools, r.Tool)) {
				return nil
			}
		}
		return errors.New("no grant matches agent, audience and tool")
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
