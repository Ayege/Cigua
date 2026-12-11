package k8s

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/ayege/cigua/adapters/outbound/inventory"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// publicEndpointLoop is an inventory loop that discovers one public
// endpoint, ai/deployment/vllm, which posture reports as CG-POS-001.
func publicEndpointLoop(c client.Client) *InventoryLoop {
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RulePosture: func(in map[string]any) domain.Decision {
		a := in["assets"].([]any)[0].(map[string]any)
		return domain.Decision{Extra: map[string]any{"violations": []any{map[string]any{"asset_id": a["id"], "detection_id": "CG-POS-001", "message": "public"}}}}
	}}}
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-POS-001", Title: "Public endpoint", Category: domain.CategoryPosture, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2003}})
	return &InventoryLoop{Client: c, Fallback: "cigua-system",
		Discover: discoverer(c, domain.Asset{Kind: domain.AssetEndpoint, Name: "vllm", Location: "ai/deployment/vllm",
			Properties: map[string]string{"namespace": "ai", "exposure": "public"}}),
		Posture: &app.EvaluatePosture{Policy: pol, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}}
}

// discoverer discovers assets and keeps them as AIAssets in c, as the
// operator wires it.
func discoverer(c client.Client, assets ...domain.Asset) *app.DiscoverAssets {
	return &app.DiscoverAssets{Clock: fakes.Clock{T: time.Unix(0, 0)}, Sources: []ports.InventorySource{staticSource{assets}},
		Store: &inventory.AIAssets{Client: c, Namespace: "cigua-system"}}
}

// reportResults returns the results of Cigua's PolicyReport in ns.
func reportResults(t *testing.T, c client.Client, ns string) []any {
	t.Helper()
	pr := &unstructured.Unstructured{}
	pr.SetGroupVersionKind(prGVK)
	if err := c.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: "cigua-ai-posture"}, pr); err != nil {
		t.Fatalf("PolicyReport not written in %s: %v", ns, err)
	}
	res, _, _ := unstructured.NestedSlice(pr.Object, "results")
	return res
}

// B383: the PolicyReport CRD ships with Kyverno. Without it an inventory run
// still mirrors the assets and succeeds; the findings it could not publish
// are logged once and counted, and published once the CRD is installed.
func TestInventoryLoopWithoutThePolicyReportCRD(t *testing.T) {
	for name, answer := range map[string]func(schema.GroupVersionKind) error{"not installed": noMatch, "removed after start": removed} {
		t.Run(name, func(t *testing.T) {
			installed := false
			b := fake.NewClientBuilder().WithScheme(scheme(t))
			notServed(prGVK.Group, func(k schema.GroupVersionKind) error {
				if installed {
					return nil
				}
				return answer(k)
			})(b)
			c := b.Build()
			var logs bytes.Buffer
			ctx := log.IntoContext(context.Background(), zap.New(zap.WriteTo(&logs)))
			l := publicEndpointLoop(c)
			reg := prometheus.NewRegistry()
			l.Unpublished = UnpublishedFindings(reg)
			for range 2 {
				if err := l.RunOnce(ctx); err != nil {
					t.Fatalf("a missing PolicyReport CRD is not a failed run: %v", err)
				}
			}
			var as v1alpha1.AIAssetList
			if err := c.List(ctx, &as); err != nil || len(as.Items) != 1 {
				t.Fatalf("the AIAssets are still written: %v %+v", err, as.Items)
			}
			if n := gauge(t, reg, "cigua_posture_findings_unpublished"); n != 1 {
				t.Errorf("unpublished findings: %v, want 1", n)
			}
			if n := strings.Count(logs.String(), "not served"); n != 1 {
				t.Errorf("logged %d times that PolicyReports are not served, want once:\n%s", n, &logs)
			}
			installed = true
			if err := l.RunOnce(ctx); err != nil {
				t.Fatal(err)
			}
			if res := reportResults(t, c, "ai"); len(res) != 1 {
				t.Fatalf("published once the CRD is installed: %v", res)
			}
			if n := gauge(t, reg, "cigua_posture_findings_unpublished"); n != 0 {
				t.Errorf("unpublished findings after install: %v, want 0", n)
			}
		})
	}
}

// gauge returns the value of the gauge name in reg (0 when absent).
func gauge(t *testing.T, reg *prometheus.Registry, name string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == name && len(mf.GetMetric()) == 1 {
			return mf.GetMetric()[0].GetGauge().GetValue()
		}
	}
	return 0
}

// reviewer stands in for the policy review's inputs: with err set it fails
// as a bad plugins file or unreadable scorecards do; otherwise it rates
// SecurityProfile strict, which has gaps.
type reviewer struct{ err error }

func (r *reviewer) Inputs(context.Context, *v1alpha1.Bundle) (app.CoverageInput, app.ProtectionConfig, error) {
	if r.err != nil {
		return app.CoverageInput{}, app.ProtectionConfig{}, r.err
	}
	strict := domain.DefaultProfile()
	strict.Name = "strict"
	return app.CoverageInput{Catalog: catalog.Default(), Targets: catalog.Targets()}, app.ProtectionConfig{Profiles: []domain.Profile{strict}}, nil
}

// postureLoop is an inventory loop over the assets in *assets that reports
// each as public (CG-POS-001) and rates the policy objects in namespace ai
// with rv. The fake client holds SecurityProfile strict in ai.
func postureLoop(t *testing.T, assets *[]domain.Asset, rv PolicyReviewer) (*InventoryLoop, client.Client) {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(
		&v1alpha1.SecurityProfile{ObjectMeta: metav1.ObjectMeta{Name: "strict", Namespace: "ai"}}).Build()
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RulePosture: func(in map[string]any) domain.Decision {
		var vs []any
		for _, a := range in["assets"].([]any) {
			vs = append(vs, map[string]any{"asset_id": a.(map[string]any)["id"], "detection_id": "CG-POS-001", "message": "public"})
		}
		return domain.Decision{Extra: map[string]any{"violations": vs}}
	}}}
	src := sourceFunc(func() []domain.Asset { return *assets })
	return &InventoryLoop{Client: c, Fallback: "cigua-system", PolicyNamespaces: []string{"ai"}, Policies: rv,
		Discover: &app.DiscoverAssets{Clock: fakes.Clock{T: time.Unix(0, 0)}, Sources: []ports.InventorySource{src}},
		Posture:  &app.EvaluatePosture{Policy: pol, Catalog: catalog.Default(), Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}}, c
}

type sourceFunc func() []domain.Asset

func (sourceFunc) Name() string                                       { return "func" }
func (f sourceFunc) Discover(context.Context) ([]domain.Asset, error) { return f(), nil }

var vllm = domain.Asset{Kind: domain.AssetEndpoint, Name: "vllm", Location: "ai/deployment/vllm", Properties: map[string]string{"namespace": "ai", "exposure": "public"}}

// policies counts the results in ns by policy id.
func policies(t *testing.T, c client.Client, ns string) map[string]int {
	t.Helper()
	n := map[string]int{}
	for _, r := range reportResults(t, c, ns) {
		n[r.(map[string]any)["policy"].(string)]++
	}
	return n
}

// B456: a failed policy review does not stop the posture reports. The run
// still publishes the posture findings and reports the review error; the
// last review's findings stand in for the failed one.
// B510: cigua_policy_review_failed is 1 while the last policy review
// failed and 0 once one ran, so the chart's alert sees a review that keeps
// failing.
func TestFailedPolicyReviewStillPublishesPosture(t *testing.T) {
	assets := []domain.Asset{vllm}
	rv := &reviewer{err: errors.New("plugins file: unreadable")}
	l, c := postureLoop(t, &assets, rv)
	reg := prometheus.NewRegistry()
	l.ReviewFailed = PolicyReviewFailed(reg)
	failed := func(want float64) {
		t.Helper()
		if n := gauge(t, reg, "cigua_policy_review_failed"); n != want {
			t.Fatalf("cigua_policy_review_failed = %v, want %v", n, want)
		}
	}
	ctx := context.Background()
	if err := l.RunOnce(ctx); err == nil || !strings.Contains(err.Error(), "policy review") || !strings.Contains(err.Error(), "unreadable") {
		t.Fatalf("the run reports the review error: %v", err)
	}
	failed(1)
	if got := policies(t, c, "ai"); got["CG-POS-001"] != 1 || len(got) != 1 {
		t.Fatalf("posture is published without review findings: %v", got)
	}
	rv.err = nil
	if err := l.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	failed(0)
	reviewed := policies(t, c, "ai")
	if reviewed["CG-POS-001"] != 1 || len(reviewed) < 2 {
		t.Fatalf("posture and review findings: %v", reviewed)
	}
	rv.err = errors.New("scorecards: unreadable")
	if err := l.RunOnce(ctx); err == nil {
		t.Fatal("the second failure is reported too")
	}
	failed(1)
	if got := policies(t, c, "ai"); !maps.Equal(got, reviewed) {
		t.Fatalf("a failed review keeps the last review's findings: %v, want %v", got, reviewed)
	}
}

// B449: a report whose namespace has no finding left is emptied, so a fixed
// weakness stops showing as fail. While the review has never succeeded, the
// run cannot tell what is fixed, and clears nothing.
func TestReportsWithoutFindingsAreCleared(t *testing.T) {
	for _, tc := range []struct {
		name      string
		reviewErr error
		want      int // results left in ai once the asset is gone
	}{
		{"no finding left", nil, 0},
		{"the review never succeeded", errors.New("plugins file: unreadable"), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assets := []domain.Asset{vllm}
			l, c := postureLoop(t, &assets, nil)
			if tc.reviewErr != nil {
				l.Policies = &reviewer{err: tc.reviewErr}
			}
			ctx := context.Background()
			_ = l.RunOnce(ctx)
			if res := reportResults(t, c, "ai"); len(res) != 1 {
				t.Fatalf("first run: %v", res)
			}
			assets = nil
			_ = l.RunOnce(ctx)
			if res := reportResults(t, c, "ai"); len(res) != tc.want {
				t.Fatalf("results left: %v, want %d", res, tc.want)
			}
			if tc.want == 0 {
				pr := &unstructured.Unstructured{}
				pr.SetGroupVersionKind(prGVK)
				_ = c.Get(ctx, types.NamespacedName{Namespace: "ai", Name: "cigua-ai-posture"}, pr)
				if fail, _, _ := unstructured.NestedInt64(pr.Object, "summary", "fail"); fail != 0 {
					t.Errorf("summary still counts %d failures", fail)
				}
			}
		})
	}
}
