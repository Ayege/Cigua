package console

import (
	"strconv"

	"github.com/ayege/cigua/core/app"
	sdk "github.com/ayege/cigua/sdk/go/scanapi"
)

// DeploymentRow is one setting of the running guard as the deployment trust
// card shows it. State is the badge ("pass", "fail", "warn" or
// "not-measured"); "" shows the value alone.
type DeploymentRow struct{ Name, Value, Note, State string }

// DeploymentCard is how the guard is deployed (GET /v1/status, ADR-0074)
// with the settings that weaken it (app.ReviewDeployment: the console has no
// risk rules of its own).
type DeploymentCard struct {
	Why   string // why every setting is unknown; "" when the status was read
	Rows  []DeploymentRow
	Risks []app.ProtectionRisk
}

// Urgent is true when a risk is medium or worse.
func (c DeploymentCard) Urgent() bool { return urgent(c.Risks) }

// The card's rows.
const (
	rowProfile    = "Default profile"
	rowExtproc    = "ext_proc mTLS"
	rowGatewayID  = "Gateway id"
	rowHeaders    = "Gateway headers"
	rowIdentity   = "Identity header"
	rowPolicy     = "Signed policy bundle"
	rowPluginTLS  = "Plugin mTLS"
	rowPluginIDs  = "Plugin identities"
	rowReplicas   = "Guard replicas"
	rowState      = "State store"
	rowFlowStore  = "Flow store"
	statePass     = "pass"
	stateFail     = "fail"
	stateWarn     = "warn"
	stateUnknown  = "not-measured"
	valueUnknown  = "unknown"
	valueNotSet   = "not set"
	backendMemory = "memory"
)

var deploymentRows = []string{rowProfile, rowExtproc, rowGatewayID, rowHeaders, rowIdentity, rowPolicy, rowPluginTLS, rowPluginIDs, rowReplicas, rowState, rowFlowStore}

// BuildDeployment is the deployment trust card of snap. Without a status
// every setting is unknown: nothing is shown as safe that was not read.
func BuildDeployment(snap Snapshot) DeploymentCard {
	var c DeploymentCard
	g := snap.Guard
	if g == nil {
		c.Why = "No guard is connected: start the console with --scan-api to read how it is deployed."
		if snap.GuardError != "" {
			c.Why = "The guard's status could not be read: " + snap.GuardError
		}
		for _, n := range deploymentRows {
			c.Rows = append(c.Rows, DeploymentRow{Name: n, Value: valueUnknown, State: stateUnknown})
		}
		return c
	}
	replicas := 0
	if snap.Metrics != nil {
		replicas = snap.Metrics.GuardReplicas
	}
	row := func(name, value, note, state string) {
		c.Rows = append(c.Rows, DeploymentRow{Name: name, Value: value, Note: note, State: state})
	}
	onOff := func(name string, on bool, yes, no string) {
		if on {
			row(name, yes, "", statePass)
		} else {
			row(name, no, "", stateFail)
		}
	}
	if def := snap.DefaultProfile(); def.NotHeld {
		row(rowProfile, def.Name, "not in this configuration", stateWarn)
	} else {
		row(rowProfile, def.Name, "what a route that names no profile runs", "")
	}
	onOff(rowExtproc, g.Extproc.Mtls, "on", "off")
	onOff(rowGatewayID, g.Extproc.GatewayIDSet, "set", valueNotSet)
	if g.Extproc.TrustGatewayHeaders {
		row(rowHeaders, "x-cigua-route and x-cigua-peer read from the gateway", "", "")
	} else {
		row(rowHeaders, "not read", "", "")
	}
	if g.Identity.IdentityHeaderSet {
		row(rowIdentity, "set", "guard.identityHeader", stateWarn)
	} else {
		row(rowIdentity, valueNotSet, "identity comes from the client certificate the gateway forwards", "")
	}
	d := app.Deployment{ExtprocMTLS: g.Extproc.Mtls, IdentityHeaderSet: g.Identity.IdentityHeaderSet,
		AllowUnsigned: g.Policy.AllowUnsigned, PluginTLS: g.Plugins.Tls, PluginIdentities: g.Plugins.IdentitiesPinned,
		State: g.State, FlowStore: g.FlowStore, Replicas: replicas}
	if len(g.Policy.Bundles) == 0 {
		row(rowPolicy, "none", "no -policy-dir: the guard runs the policy built into it", "")
	}
	for i, b := range g.Policy.Bundles {
		name := rowPolicy
		if len(g.Policy.Bundles) > 1 {
			name += " " + strconv.Itoa(i+1)
		}
		if !b.Signed {
			d.UnsignedBundles++
			row(name, "unsigned", "", stateFail)
			continue
		}
		row(name, "signed", bundleNote(b), statePass)
	}
	if rj := g.Policy.LastRejected; rj != nil {
		d.RejectedReason = rj.Reason
		row("Last refused reload", rj.Reason, rj.At.UTC().Format(TableTime), stateFail)
	}
	onOff(rowPluginTLS, g.Plugins.Tls, "on", "off")
	onOff(rowPluginIDs, g.Plugins.IdentitiesPinned, "pinned", "not all pinned")
	if replicas > 0 {
		row(rowReplicas, strconv.Itoa(replicas)+" seen by Prometheus", "", "")
	} else {
		row(rowReplicas, valueUnknown, "read from Prometheus (--prometheus)", stateUnknown)
	}
	store := func(name, backend, shared string) {
		switch {
		case backend == shared:
			row(name, backend, "shared by every replica", statePass)
		case backend != backendMemory:
			row(name, "unknown backend "+strconv.Quote(backend), "", stateUnknown)
		case replicas == 0:
			row(name, "memory, replicas unknown", "safe with one replica only", stateUnknown)
		case replicas == 1:
			// No badge: a Prometheus that scrapes through a Service sees one
			// series however many replicas run.
			row(name, "memory, one replica seen", "safe only if that is every replica; lost when it restarts", "")
		default:
			row(name, "memory, "+strconv.Itoa(replicas)+" replicas", "each replica holds its own", stateFail)
		}
	}
	store(rowState, g.State, "kubernetes")
	store(rowFlowStore, g.FlowStore, "jetstream")
	c.Risks = app.ReviewDeployment(d)
	return c
}

// bundleNote says who signed a bundle, which one and when.
func bundleNote(b sdk.PolicyBundleStatus) string {
	note := b.Signer + " · " + b.Digest
	if b.SignedAt != nil {
		note += " · " + b.SignedAt.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	return note
}
