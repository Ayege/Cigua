package k8s

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/internal/wiring"
)

func bundleRule(reason string) string {
	return "package custom.bundle\n\nimport rego.v1\n\ndecision := {\"action\": \"block\", \"reasons\": [\"" + reason + "\"]}\n"
}

// bundleKeys is a signing key and its public key file.
type bundleKeys struct {
	signer  *attest.Signer
	pubFile string
}

func newBundleKeys(t *testing.T) bundleKeys {
	t.Helper()
	priv, pub, err := attest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := attest.ParsePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "policy.pub")
	if err := os.WriteFile(p, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	return bundleKeys{&attest.Signer{Private: k}, p}
}

// signed returns ConfigMap data: files plus their bundle.dsse signed by k at at.
func (k bundleKeys) signed(t *testing.T, files map[string]string, at time.Time) map[string]string {
	t.Helper()
	pd := attest.PolicyDir{Name: "my-policy", Files: map[string][]byte{}}
	for n, c := range files {
		pd.Files[n] = []byte(c)
	}
	e, err := k.signer.Sign(context.Background(), attest.PolicyStatement(pd, at))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := attest.MarshalEnvelope(e)
	out := map[string]string{PolicyEnvelopeKey: string(b)}
	for n, c := range files {
		out[n] = c
	}
	return out
}

func policyCM(name string, data map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "cigua-system", Name: name}, Data: data}
}

// TestPolicyBundleRendersOnlySignedBundles (ADR-0045): the operator copies
// a source bundle into the guards' ConfigMap only when its envelope
// verifies with the trusted key, its files match, it is not older than the
// bundle rendered now and it compiles. Anything else gets a Warning event
// and the rendered bundle stays.
func TestPolicyBundleRendersOnlySignedBundles(t *testing.T) {
	ctx := context.Background()
	keys := newBundleKeys(t)
	check, err := wiring.PolicyBundleCheck(wiring.PolicyTrust{Keys: []string{keys.pubFile}})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	v0 := keys.signed(t, map[string]string{"bundle.rego": bundleRule("v0")}, t0.Add(-time.Hour))
	v1 := keys.signed(t, map[string]string{"bundle.rego": bundleRule("v1")}, t0)
	c := fake.NewClientBuilder().WithScheme(podScheme(t)).WithObjects(policyCM("my-policy", v1)).Build()
	ev := &eventLog{}
	r := &PolicyBundleReconciler{Client: c, Namespace: "cigua-system", Source: "my-policy", Name: "cigua-guard-policy", Check: check, Recorder: ev}
	rendered := func() map[string]string {
		t.Helper()
		out := &corev1.ConfigMap{}
		if err := c.Get(ctx, types.NamespacedName{Namespace: "cigua-system", Name: "cigua-guard-policy"}, out); err != nil {
			t.Fatal(err)
		}
		return out.Data
	}
	setSource := func(data map[string]string) {
		t.Helper()
		src := &corev1.ConfigMap{}
		if err := c.Get(ctx, types.NamespacedName{Namespace: "cigua-system", Name: "my-policy"}, src); err != nil {
			t.Fatal(err)
		}
		src.Data = data
		if err := c.Update(ctx, src); err != nil {
			t.Fatal(err)
		}
	}
	reconcile := func() {
		t.Helper()
		if _, err := r.Reconcile(ctx, ctrl.Request{}); err != nil {
			t.Fatal(err)
		}
	}

	reconcile()
	if got := rendered(); got["bundle.rego"] != bundleRule("v1") || got[PolicyEnvelopeKey] != v1[PolicyEnvelopeKey] {
		t.Fatalf("signed bundle not rendered: %v", got)
	}
	if e := ev.about("my-policy"); len(e) != 1 || !strings.Contains(e[0], "Normal PolicyBundleRendered") || !strings.Contains(e[0], "1 files signed by key ") {
		t.Fatalf("events %v", e)
	}

	wrong := newBundleKeys(t)
	for _, tt := range []struct {
		name string
		data map[string]string
		want string
	}{
		{"one changed byte", with(v1, "bundle.rego", bundleRule("v2")), `changed: "bundle.rego"`},
		{"missing file", without(v1, "bundle.rego"), `missing: "bundle.rego"`},
		{"extra file", with(v1, "override.rego", "package custom.extra\n"), `not in the manifest: "override.rego"`},
		{"no envelope", without(v1, PolicyEnvelopeKey), "not signed"},
		{"wrong key", wrong.signed(t, map[string]string{"bundle.rego": bundleRule("v2")}, t0.Add(time.Hour)), "no signature verified"},
		{"replayed older bundle", v0, "before the newest bundle loaded"},
		{"does not compile", keys.signed(t, map[string]string{"bundle.rego": "package custom.bundle\n\ndecision := {\n"}, t0.Add(time.Hour)), "rego_parse_error"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ev.list = nil
			setSource(tt.data)
			reconcile()
			if got := rendered(); got["bundle.rego"] != bundleRule("v1") || got[PolicyEnvelopeKey] != v1[PolicyEnvelopeKey] || len(got) != 2 {
				t.Fatalf("rendered bundle changed: %v", got)
			}
			if e := ev.about("my-policy"); len(e) != 1 || !strings.Contains(e[0], "Warning PolicyBundleRefused") || !strings.Contains(e[0], tt.want) {
				t.Fatalf("events %v, want one refusal containing %q", e, tt.want)
			}
		})
	}

	// A newer signed bundle replaces it.
	v2 := keys.signed(t, map[string]string{"bundle.rego": bundleRule("v2")}, t0.Add(2*time.Hour))
	setSource(v2)
	reconcile()
	if got := rendered(); got["bundle.rego"] != bundleRule("v2") {
		t.Fatalf("newer bundle not rendered: %v", got)
	}
}

// TestPolicyBundleAllowUnsigned: with --allow-unsigned-policy an unsigned
// source is rendered (the guard reports it as a coverage gap).
func TestPolicyBundleAllowUnsigned(t *testing.T) {
	check, err := wiring.PolicyBundleCheck(wiring.PolicyTrust{AllowUnsigned: true})
	if err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(podScheme(t)).WithObjects(policyCM("my-policy", map[string]string{"bundle.rego": bundleRule("dev")})).Build()
	ev := &eventLog{}
	r := &PolicyBundleReconciler{Client: c, Namespace: "cigua-system", Source: "my-policy", Name: "cigua-guard-policy", Check: check, Recorder: ev}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{}); err != nil {
		t.Fatal(err)
	}
	out := &corev1.ConfigMap{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "cigua-system", Name: "cigua-guard-policy"}, out); err != nil {
		t.Fatal(err)
	}
	if out.Data["bundle.rego"] != bundleRule("dev") || out.Labels[v1alpha1.ManagedByLabelKey] != "cigua" {
		t.Fatalf("rendered %+v", out)
	}
	if e := ev.about("my-policy"); len(e) != 1 || !strings.Contains(e[0], "unsigned (no bundle.dsse; --allow-unsigned-policy)") {
		t.Fatalf("events %v", e)
	}
}

func with(m map[string]string, k, v string) map[string]string {
	out := map[string]string{k: v}
	for a, b := range m {
		if a != k {
			out[a] = b
		}
	}
	return out
}

func without(m map[string]string, k string) map[string]string {
	out := map[string]string{}
	for a, b := range m {
		if a != k {
			out[a] = b
		}
	}
	return out
}
