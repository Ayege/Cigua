package console

import (
	"strings"
	"testing"
	"time"

	sdk "github.com/ayege/cigua/sdk/go/scanapi"
)

// safeGuard is the status of a guard with nothing to report.
func safeGuard() *sdk.DeploymentStatus {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	signer, digest := "key ab12", "sha256:cd34"
	return &sdk.DeploymentStatus{Version: "1.0.0", State: "kubernetes", FlowStore: "jetstream", DefaultProfile: "default",
		Extproc:       sdk.ExtprocStatus{Mtls: true, GatewayIDSet: true},
		Policy:        sdk.PolicyStatus{Bundles: []sdk.PolicyBundleStatus{{Signed: true, Signer: signer, Digest: digest, SignedAt: &at}}},
		Plugins:       sdk.PluginsStatus{Tls: true, IdentitiesPinned: true},
		ReasoningBind: true, A2aBind: true, ResponseInspection: true}
}

// card is the deployment trust card of the Settings page.
func card(t *testing.T, edit func(*Snapshot)) string {
	t.Helper()
	f := newFake()
	edit(&f.snap)
	_, h := newServer(t, f, Auth{LocalToken: "tok"})
	body := do(h, "GET", "/sources", nil, cookie).Body.String()
	_, rest, ok := strings.Cut(body, `id="deployment"`)
	if !ok {
		t.Fatalf("no deployment card\n%s", body)
	}
	out, _, _ := strings.Cut(rest, "</section>")
	return out
}

func TestDeploymentCard(t *testing.T) {
	replicas := func(n int) *Metrics { return &Metrics{GuardReplicas: n} }
	safe := card(t, func(s *Snapshot) { s.Guard, s.Metrics = safeGuard(), replicas(3) })
	for _, want := range []string{"Deployment trust", "ext_proc mTLS", "signed", "key ab12", "sha256:cd34", "2026-12-01 10:00:00 UTC",
		"Plugin mTLS", "pinned", "jetstream", "3 seen by Prometheus", "Identity header", "not set"} {
		if !strings.Contains(safe, want) {
			t.Errorf("safe: no %q\n%s", want, safe)
		}
	}
	if strings.Contains(safe, "weaken") || strings.Contains(safe, "st fail") {
		t.Errorf("safe: a risk is shown\n%s", safe)
	}

	bad := card(t, func(s *Snapshot) {
		g := safeGuard()
		g.Extproc = sdk.ExtprocStatus{}
		g.Identity.IdentityHeaderSet = true
		g.Policy = sdk.PolicyStatus{AllowUnsigned: true, Bundles: []sdk.PolicyBundleStatus{{}}}
		g.Plugins = sdk.PluginsStatus{}
		g.FlowStore = "memory"
		s.Guard, s.Metrics = g, replicas(2)
	})
	for _, want := range []string{"Settings that weaken this deployment", `role="alert"`, "guard.extprocTLS.enabled", "guard.identityHeader",
		"guard.policyBundle", "plugins.tls", "guard.flowStore.backend", "unsigned", "2 seen by Prometheus"} {
		if !strings.Contains(bad, want) {
			t.Errorf("bad: no %q\n%s", want, bad)
		}
	}

	// Memory stores with an unknown replica count are not green, and claim
	// no risk either.
	for name, m := range map[string]*Metrics{"no Prometheus": nil, "no series": replicas(0)} {
		got := card(t, func(s *Snapshot) {
			g := safeGuard()
			g.FlowStore, g.State = "memory", "memory"
			s.Guard, s.Metrics = g, m
		})
		if strings.Count(got, "replicas unknown") != 2 || strings.Contains(got, "weaken") {
			t.Errorf("%s: memory stores\n%s", name, got)
		}
	}

	// One series may be one Service in front of many replicas: not green.
	one := card(t, func(s *Snapshot) {
		g := safeGuard()
		g.FlowStore = "memory"
		s.Guard, s.Metrics = g, replicas(1)
	})
	_, flow, _ := strings.Cut(one, "Flow store")
	if !strings.Contains(flow, "memory, one replica seen") || strings.Contains(flow, "st pass") {
		t.Errorf("one replica seen\n%s", one)
	}

	// Without a status nothing is green: every setting is unknown.
	for name, tc := range map[string]struct{ err, want string }{
		"not connected": {"", "--scan-api"},
		"unreachable":   {"connection refused " + xss, "connection refused"},
	} {
		got := card(t, func(s *Snapshot) { s.GuardError, s.Metrics = tc.err, replicas(3) })
		if strings.Contains(got, "st pass") || strings.Contains(got, "st fail") || !strings.Contains(got, "unknown") || !strings.Contains(got, tc.want) {
			t.Errorf("%s:\n%s", name, got)
		}
		if strings.Contains(got, xss) {
			t.Errorf("%s: the error is not escaped\n%s", name, got)
		}
	}

	// An unknown backend is unknown, not green.
	other := card(t, func(s *Snapshot) {
		g := safeGuard()
		g.State, g.FlowStore = "etcd", "redis"
		s.Guard, s.Metrics = g, replicas(3)
	})
	if strings.Count(other, "unknown backend") != 2 {
		t.Errorf("unknown backends\n%s", other)
	}
}
