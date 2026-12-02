package consoledata

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/thureon/thureon/adapters/outbound/scanapi"
	"github.com/thureon/thureon/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestLocalModeAndPrometheus(t *testing.T) {
	prom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		label := "action"
		if strings.Contains(q, "detection_id") {
			label = "detection_id"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"result": []any{
			map[string]any{"metric": map[string]string{label: "block"}, "value": []any{1, "7"}},
			map[string]any{"metric": map[string]string{label: "allow"}, "value": []any{1, "93"}},
		}}})
	}))
	defer prom.Close()
	s := &Source{ConfigDir: "../../../examples/guard/config", Prometheus: prom.URL}
	snap := s.Snapshot(context.Background())
	if snap.Mode != "local" || len(snap.Profiles) == 0 || len(snap.AgentPolicies) == 0 || len(snap.Warnings) != 0 {
		t.Fatalf("local snapshot: %+v", snap)
	}
	if snap.Metrics == nil || snap.Metrics.Verdicts["block"] != 7 || len(snap.Metrics.TopDetections) != 2 || snap.Metrics.TopDetections[0].Value != 93 {
		t.Fatalf("metrics: %+v", snap.Metrics)
	}
	bad := (&Source{ConfigDir: "/does/not/exist", Prometheus: "http://127.0.0.1:1"}).Snapshot(context.Background())
	if len(bad.Warnings) != 2 {
		t.Fatalf("failing sources must become warnings: %v", bad.Warnings)
	}
	if _, ok, _ := (&Source{}).Approvals(context.Background()); ok {
		t.Fatal("approvals must report unconfigured without a Scan API")
	}
}

func TestClusterMode(t *testing.T) {
	sch := runtime.NewScheme()
	_ = v1alpha1.AddToScheme(sch)
	pr := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "wgpolicyk8s.io/v1alpha2", "kind": "PolicyReport",
		"metadata": map[string]any{"name": "thureon", "namespace": "ai"},
		"results": []any{map[string]any{"policy": "thureon", "rule": "TH-POS-004", "result": "fail", "severity": "high",
			"message": "privileged", "resources": []any{map[string]any{"kind": "Deployment", "name": "vllm"}}}},
	}}
	for _, k := range []string{"PolicyReport", "ClusterPolicyReport"} {
		sch.AddKnownTypeWithName(schema.GroupVersionKind{Group: "wgpolicyk8s.io", Version: "v1alpha2", Kind: k}, &unstructured.Unstructured{})
		sch.AddKnownTypeWithName(schema.GroupVersionKind{Group: "wgpolicyk8s.io", Version: "v1alpha2", Kind: k + "List"}, &unstructured.UnstructuredList{})
	}
	c := fake.NewClientBuilder().WithScheme(sch).WithObjects(
		&v1alpha1.AIAsset{ObjectMeta: metav1.ObjectMeta{Name: "m", Namespace: "ai"}, Spec: v1alpha1.AIAssetSpec{Kind: "model", Name: "llama", Location: "ai/vllm"}},
		&v1alpha1.AgentPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "ai"}, Spec: v1alpha1.AgentPolicySpec{Agents: []string{"spiffe://x/*"}}},
		pr,
	).Build()
	snap := (&Source{Cluster: c}).Snapshot(context.Background())
	if snap.Mode != "cluster" || len(snap.Assets) != 1 || len(snap.AgentPolicies) != 1 {
		t.Fatalf("cluster snapshot: %+v", snap)
	}
	if len(snap.Findings) != 1 || snap.Findings[0].Resource != "Deployment/vllm" || snap.Findings[0].Result != "fail" {
		t.Fatalf("policy report results: %+v (warnings %v)", snap.Findings, snap.Warnings)
	}
}

func TestDecideRecordsTheHuman(t *testing.T) {
	var reason string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		reason = in["reason"]
		_, _ = w.Write([]byte(`{"id":"a1","status":"denied"}`))
	}))
	defer srv.Close()
	s := &Source{ScanAPI: &scanapi.Client{BaseURL: srv.URL}}
	if _, err := s.Decide(context.Background(), "a1", false, "alice", "too large"); err != nil || reason != "[console:alice] too large" {
		t.Fatalf("decide: %v %q", err, reason)
	}
}
