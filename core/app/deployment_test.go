package app

import (
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// safeDeployment is a deployment with nothing to report.
func safeDeployment() Deployment {
	return Deployment{ExtprocMTLS: true, PluginTLS: true, PluginIdentities: true, State: "kubernetes", FlowStore: "jetstream", Replicas: 3}
}

func TestReviewDeployment(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Deployment)
		want []string // the settings reported, most severe first
		top  domain.Severity
	}{
		{"safe", func(*Deployment) {}, nil, domain.SeverityUnknown},
		{"plaintext ext_proc", func(d *Deployment) { d.ExtprocMTLS = false }, []string{"guard.extprocTLS.enabled"}, domain.SeverityHigh},
		{"identity header", func(d *Deployment) { d.IdentityHeaderSet = true }, []string{"guard.identityHeader"}, domain.SeverityLow},
		{"identity header never read", func(d *Deployment) { d.IdentityHeaderSet, d.ExtprocMTLS = true, false },
			[]string{"guard.extprocTLS.enabled", "guard.identityHeader"}, domain.SeverityHigh},
		{"unsigned bundle", func(d *Deployment) { d.AllowUnsigned, d.UnsignedBundles = true, 1 }, []string{"guard.policyBundle"}, domain.SeverityHigh},
		{"unsigned allowed", func(d *Deployment) { d.AllowUnsigned = true }, []string{"guard.policyBundle"}, domain.SeverityMedium},
		{"refused reload", func(d *Deployment) { d.RejectedReason = "signature" }, []string{"guard.policyBundle"}, domain.SeverityMedium},
		{"plaintext plugins", func(d *Deployment) { d.PluginTLS, d.PluginIdentities = false, false }, []string{"plugins.tls"}, domain.SeverityHigh},
		{"unpinned plugins", func(d *Deployment) { d.PluginIdentities = false }, []string{"plugins.tls"}, domain.SeverityMedium},
		{"memory flow store, replicas", func(d *Deployment) { d.FlowStore = "memory" }, []string{"guard.flowStore.backend"}, domain.SeverityHigh},
		{"memory flow store, one replica", func(d *Deployment) { d.FlowStore, d.Replicas = "memory", 1 }, nil, domain.SeverityUnknown},
		{"memory flow store, replicas unknown", func(d *Deployment) { d.FlowStore, d.Replicas = "memory", 0 }, nil, domain.SeverityUnknown},
		{"memory state, replicas", func(d *Deployment) { d.State = "memory" }, []string{"guard.state"}, domain.SeverityHigh},
	} {
		d := safeDeployment()
		tc.edit(&d)
		rs := ReviewDeployment(d)
		var got []string
		for _, r := range rs {
			got = append(got, r.Setting)
			if r.Message == "" || r.Fix == "" || strings.HasSuffix(r.Message, ".") {
				t.Errorf("%s: risk %+v", tc.name, r)
			}
		}
		if !slices.Equal(got, tc.want) || MostSevere(rs) != tc.top {
			t.Errorf("%s: %v (%v), want %v (%v)", tc.name, got, MostSevere(rs), tc.want, tc.top)
		}
	}
}
