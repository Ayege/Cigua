package app

import "github.com/ayege/cigua/core/domain"

// Deployment is how a running guard is deployed (ADR-0074), as far as it
// decides whether identity, policy and flow state can be trusted. Settings
// that are flags and chart values, not policy objects, are reviewed here.
type Deployment struct {
	ExtprocMTLS       bool   // ext_proc authenticates the gateway (ADR-0042)
	IdentityHeaderSet bool   // the agent's identity may come from a header
	AllowUnsigned     bool   // a policy directory may run unsigned (ADR-0045)
	UnsignedBundles   int    // policy directories in effect without a signature
	RejectedReason    string // why the last reload was refused; "" for none
	PluginTLS         bool   // no plugin is reached in plaintext beyond loopback
	PluginIdentities  bool   // every plugin is reached over mTLS with a pinned identity
	State, FlowStore  string // "memory" or a shared backend
	Replicas          int    // guard replicas seen; 0: not known
}

// memoryStore is the backend that lives in one replica's memory.
const memoryStore = "memory"

// ReviewDeployment returns the settings of a running guard that weaken it,
// most severe first. An unknown replica count is not one replica: the caller
// shows the stores as unknown, and no risk is claimed here.
func ReviewDeployment(d Deployment) []ProtectionRisk {
	var out []ProtectionRisk
	add := func(setting string, sev domain.Severity, msg, fix string) {
		out = append(out, ProtectionRisk{Setting: setting, Severity: sev, Message: msg, Fix: fix})
	}
	if !d.ExtprocMTLS {
		add("guard.extprocTLS.enabled", domain.SeverityHigh, "ext_proc is served in plaintext: the guard authenticates no gateway, so no request carries an identity and anyone who reaches the port can call it",
			"enable it and set guard.extprocTLS.gatewayID to the gateway's SPIFFE ID")
	}
	switch {
	case !d.IdentityHeaderSet:
	case !d.ExtprocMTLS:
		add("guard.identityHeader", domain.SeverityLow, "an identity header is set but never read: the guard reads it from an authenticated gateway only",
			"enable guard.extprocTLS, or unset the header")
	default:
		add("guard.identityHeader", domain.SeverityLow, "the agent's identity is read from a header when the gateway sends no client certificate: a gateway that does not overwrite it lets a client name itself",
			"make the gateway overwrite the header, or unset it and identify agents by client certificate")
	}
	switch {
	case d.UnsignedBundles > 0:
		add("guard.policyBundle", domain.SeverityHigh, "a policy directory runs without a verified signature (CG-POS-027): whoever can write it decides what the guard allows",
			"sign it with cigua policy sign and drop -allow-unsigned-policy")
	case d.AllowUnsigned:
		add("guard.policyBundle", domain.SeverityMedium, "the guard may load an unsigned policy directory at its next reload",
			"drop -allow-unsigned-policy")
	}
	if d.RejectedReason != "" {
		add("guard.policyBundle", domain.SeverityMedium, "the last policy reload was refused ("+d.RejectedReason+"): the guard runs the older policy",
			"read the guard's log, fix the bundle and sign it again")
	}
	switch {
	case !d.PluginTLS:
		add("plugins.tls", domain.SeverityHigh, "a plugin is reached in plaintext: the content it inspects can be read and its verdicts changed on the network",
			"enable plugins.tls")
	case !d.PluginIdentities:
		add("plugins.tls", domain.SeverityMedium, "a plugin is not reached over mTLS with a pinned identity: another process can answer in its place",
			"enable plugins.tls and pin each plugin's identity")
	}
	if d.Replicas > 1 && d.State == memoryStore {
		add("guard.state", domain.SeverityHigh, "approvals, grants and quarantines are held in each replica's memory: a quarantine or a decision applies on one replica only",
			"set guard.state=kubernetes, or run one replica")
	}
	if d.Replicas > 1 && d.FlowStore == memoryStore {
		add("guard.flowStore.backend", domain.SeverityHigh, "flow state and task plans are held in each replica's memory: a tool call on another replica does not see the untrusted content its session read",
			"set guard.flowStore.backend=jetstream, run one replica, or pin every session to one replica (guard.flowRouting)")
	}
	return sortRisks(out)
}
