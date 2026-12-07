package consoledata

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ayege/cigua/adapters/inbound/console"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

func TestTrustLocalStore(t *testing.T) {
	ctx := context.Background()
	if _, err := (&Source{}).Trust(ctx); !errors.Is(err, console.ErrNotConfigured) {
		t.Fatalf("no trust file: %v", err)
	}
	path := filepath.Join(t.TempDir(), "trust.json")
	s := &Source{TrustFile: path}
	if ts, err := s.Trust(ctx); err != nil || ts != nil {
		t.Fatalf("a missing file is an empty store: %v %v", ts, err)
	}
	ft := &store.FileTrust{Path: path}
	for _, d := range []domain.TrustDecision{{Digest: "sha256:a", Name: "a", State: domain.TrustTrusted}, {Digest: "sha256:b", Name: "b", State: domain.TrustRevoked}} {
		if err := ft.Put(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	ts, err := s.Trust(ctx)
	if err != nil || len(ts) != 2 || ts[0].State != domain.TrustRevoked {
		t.Fatalf("revoked first: %v %+v", err, ts)
	}
}

func TestTrustClusterAndConfigKinds(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(clusterScheme()).WithObjects(
		&v1alpha1.SkillTrust{ObjectMeta: metav1.ObjectMeta{Name: "ok", Namespace: "ai"}, Spec: v1alpha1.SkillTrustSpec{Name: "pdf", Digest: "sha256:1", Desired: "trusted"}},
		&v1alpha1.SkillTrust{ObjectMeta: metav1.ObjectMeta{Name: "bad", Namespace: "ai"}, Spec: v1alpha1.SkillTrustSpec{Name: "evil", Digest: "sha256:2", Desired: "trusted"},
			Status: v1alpha1.SkillTrustStatus{State: "revoked", Reason: "exfil", Actor: "amy"}},
		&v1alpha1.GatewayPolicy{ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "ai"}, Spec: v1alpha1.GatewayPolicySpec{TargetRef: "openai", Profile: "default"}},
		&v1alpha1.ScanPolicy{ObjectMeta: metav1.ObjectMeta{Name: "sp", Namespace: "ai"}, Spec: v1alpha1.ScanPolicySpec{ImageReferences: []string{"ghcr.io/*"}}},
		&v1alpha1.CiguaPlugin{ObjectMeta: metav1.ObjectMeta{Name: "pl", Namespace: "ai"}, Spec: v1alpha1.CiguaPluginSpec{Kind: "detector"}},
	).Build()
	s := &Source{Cluster: c, PolicyNamespaces: []string{"ai"}} // the GatewayPolicy is in "ai" (B217)
	ts, err := s.Trust(context.Background())
	if err != nil || len(ts) != 2 || ts[0].Name != "evil" || ts[0].Reason != "exfil" || ts[1].State != domain.TrustTrusted {
		t.Fatalf("SkillTrust: %v %+v", err, ts)
	}
	snap := s.Snapshot(context.Background(), console.NeedConfig)
	if len(snap.Routes) != 1 || len(snap.ScanPolicies) != 1 || len(snap.Plugins) != 1 {
		t.Fatalf("config kinds: routes %d scans %d plugins %d (warnings %v)", len(snap.Routes), len(snap.ScanPolicies), len(snap.Plugins), snap.Warnings)
	}
}

func TestIntelCache(t *testing.T) {
	ctx := context.Background()
	if _, err := (&Source{}).Intel(ctx); !errors.Is(err, console.ErrNotConfigured) {
		t.Fatalf("no intel dir: %v", err)
	}
	dir := t.TempDir()
	in, err := (&Source{IntelDir: dir}).Intel(ctx)
	if err != nil || in.Location != dir || len(in.Advisories) != 0 || !in.Updated.IsZero() {
		t.Fatalf("never synced: %+v %v", in, err)
	}
	if err := (&store.Advisories{Dir: dir}).Put(ctx, domain.Advisory{ID: "MAL-1", Malicious: true}); err != nil {
		t.Fatal(err)
	}
	in, err = (&Source{IntelDir: dir}).Intel(ctx)
	if err != nil || len(in.Advisories) != 1 || in.Updated.IsZero() {
		t.Fatalf("synced: %+v %v", in, err)
	}
	src := (&Source{IntelDir: dir, TrustFile: "t.json"}).Sources()
	seen := map[string]bool{}
	for _, x := range src {
		seen[x.Key] = x.Configured
	}
	if !seen["intel"] || !seen["trust"] {
		t.Fatalf("sources: %+v", src)
	}
}
