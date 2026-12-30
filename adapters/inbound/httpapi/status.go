package httpapi

import (
	"net/http"
	"time"

	"github.com/ayege/cigua/internal/httpjson"
)

// DeploymentStatus is how the guard is deployed (GET /v1/status,
// ADR-0074): booleans, enumerations, identifiers, versions and times only.
// No field may hold a path, a file name, a header name, a URL, a Scan API
// key name or a session key id: a query key's holder reads it.
type DeploymentStatus struct {
	Version  string         `json:"version"`
	Extproc  ExtprocStatus  `json:"extproc"`
	Identity IdentityStatus `json:"identity"`
	Policy   PolicyStatus   `json:"policy"`
	Plugins  PluginsStatus  `json:"plugins"`
	// State is the backend of approvals, grants and quarantines: memory or
	// kubernetes. FlowStore is the backend of flow state: memory or
	// jetstream.
	State     string `json:"state"`
	FlowStore string `json:"flow_store"`
	// DefaultProfile names the profile routes that name none run.
	DefaultProfile     string `json:"default_profile"`
	ReasoningBind      bool   `json:"reasoning_bind"`
	A2ABind            bool   `json:"a2a_bind"`
	RequireAgentPolicy bool   `json:"require_agent_policy"`
	ResponseInspection bool   `json:"response_inspection"`
	BrokerEnabled      bool   `json:"broker_enabled"`
	// ApprovalDecidedBy: an approval decision takes decided_by. The API
	// sets it; a client reads it before it relies on the field, since a
	// guard without it ignores the field.
	ApprovalDecidedBy bool `json:"approval_decided_by"`
}

// ExtprocStatus is how ext_proc trusts its peer (ADR-0042, ADR-0043).
type ExtprocStatus struct {
	MTLS                bool `json:"mtls"`
	GatewayIDSet        bool `json:"gateway_id_set"`
	TrustGatewayHeaders bool `json:"trust_gateway_headers"`
}

// IdentityStatus says which identity sources are set, never their names
// (ADR-0044).
type IdentityStatus struct {
	IdentityHeaderSet bool `json:"identity_header_set"`
	SessionHeaderSet  bool `json:"session_header_set"`
	SessionKeysLoaded bool `json:"session_keys_loaded"`
}

// PolicyStatus is the policy in effect (ADR-0045). Bundles are the policy
// directories in flag order, without their paths.
type PolicyStatus struct {
	AllowUnsigned bool                 `json:"allow_unsigned"`
	Bundles       []PolicyBundleStatus `json:"bundles"`
	LastRejected  *PolicyRejection     `json:"last_rejected,omitempty"`
}

// PolicyBundleStatus is one policy directory: whether it verified and, when
// it did, who signed it, its digest and its signing time.
type PolicyBundleStatus struct {
	Signed   bool       `json:"signed"`
	Signer   string     `json:"signer,omitempty"`
	Digest   string     `json:"digest,omitempty"`
	SignedAt *time.Time `json:"signed_at,omitempty"`
}

// PolicyRejection is the last refused reload: its reason code and time,
// never the error text, which names files.
type PolicyRejection struct {
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// PluginsStatus is how the guard reaches its Detector and Extractor
// plugins (ADR-0046): TLS is false when one is reached in plaintext beyond
// loopback, IdentitiesPinned when one is reached without mTLS at all.
type PluginsStatus struct {
	TLS              bool `json:"tls"`
	IdentitiesPinned bool `json:"identities_pinned"`
}

// ReasonDraining is /readyz's reason from SIGTERM. The reasons are a
// fixed list (ADR-0074): no path, file name or error text reaches /readyz,
// which answers without a key.
const ReasonDraining = "draining"

// readyz answers 200 "ready", or 503 "not_ready" with a reason code. A
// refused policy reload keeps the guard ready: it still serves with the
// bundles in effect, and failing every replica's readiness at once would
// stop all traffic (ADR-0045). The policy facts are on /v1/status.
func (a *API) readyz(w http.ResponseWriter, _ *http.Request) {
	select {
	case <-a.Draining:
		httpjson.Write(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready", "reason": ReasonDraining})
	default:
		httpjson.Write(w, http.StatusOK, map[string]string{"status": "ready"})
	}
}

// statusAuth admits query and approver keys only (ADR-0074): an
// application key acts as an agent, the adversary, and a guard without
// keys answers no one, unlike the other routes of a keyless local API.
func (a *API) statusAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(a.principals()) == 0 {
			httpjson.Write(w, http.StatusUnauthorized, map[string]any{"error": "the deployment status needs a query key (CIGUA_QUERY_KEYS) or an approver key"})
			return
		}
		r, ok := a.authenticated(w, r)
		if !ok {
			return
		}
		if p, _ := principalOf(r); !p.Query && !p.Approver {
			httpjson.Write(w, http.StatusForbidden, map[string]any{"error": "the deployment status needs a query key (CIGUA_QUERY_KEYS) or an approver key"})
			return
		}
		h(w, r)
	}
}

func (a *API) status(w http.ResponseWriter, _ *http.Request) {
	s := a.Status()
	s.ApprovalDecidedBy = true
	if s.Policy.Bundles == nil {
		s.Policy.Bundles = []PolicyBundleStatus{}
	}
	httpjson.Write(w, http.StatusOK, s)
}
