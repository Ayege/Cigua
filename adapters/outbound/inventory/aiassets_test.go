package inventory

import (
	"context"
	"maps"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

// The AIAsset store mirrors the inventory as AIAsset resources. It
// creates and updates them, keeps the register people wrote and returns it
// in the properties (CG-POS-017), removes the managed assets that vanished
// (only from a complete inventory) and leaves AIAssets it does not manage
// alone.
func TestAIAssetsReplace(t *testing.T) {
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	managed := map[string]string{v1alpha1.ManagedByLabelKey: v1alpha1.ManagedByValue}
	stale := &v1alpha1.AIAsset{ObjectMeta: metav1.ObjectMeta{Name: "endpoint-gone-abcdef", Namespace: "ai", Labels: managed}}
	hand := &v1alpha1.AIAsset{ObjectMeta: metav1.ObjectMeta{Name: "by-hand", Namespace: "ai"}}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(stale, hand).Build()
	store := &AIAssets{Client: c, Namespace: "cigua-system"}
	ctx := context.Background()
	assets := []domain.Asset{
		{ID: "endpoint-0123456789ab", Kind: domain.AssetEndpoint, Name: "vllm", Location: "ai/deployment/vllm", Source: "kubernetes",
			Properties: map[string]string{"namespace": "ai", "exposure": "public"}},
		{ID: "model-ba9876543210", Kind: domain.AssetModel, Name: "Llama 3", Location: "s3://models/llama"},
	}
	got, err := store.Replace(ctx, assets, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Properties["registered"] != "" {
		t.Fatalf("first run returns the assets as discovered: %+v", got)
	}
	var vllm v1alpha1.AIAsset
	if err := c.Get(ctx, client.ObjectKey{Namespace: "ai", Name: "endpoint-vllm-6789ab"}, &vllm); err != nil {
		t.Fatalf("vllm AIAsset not written in its namespace: %v", err)
	}
	if vllm.Spec.Location != "ai/deployment/vllm" || vllm.Labels["cigua.dev/asset-kind"] != "endpoint" || vllm.Labels[v1alpha1.ManagedByLabelKey] != v1alpha1.ManagedByValue {
		t.Fatalf("unexpected AIAsset %+v", vllm)
	}
	var model v1alpha1.AIAsset
	if err := c.Get(ctx, client.ObjectKey{Namespace: "cigua-system", Name: "model-llama-3-543210"}, &model); err != nil {
		t.Fatalf("an asset without a namespace goes to the store's namespace: %v", err)
	}
	vllm.Spec.Register = &v1alpha1.AIRegister{Owner: "ml-team", RiskTier: "high"}
	if err := c.Update(ctx, &vllm); err != nil {
		t.Fatal(err)
	}
	// An incomplete inventory (a source failed) removes nothing.
	if _, err := store.Replace(ctx, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKey{Namespace: "cigua-system", Name: "model-llama-3-543210"}, &model); err != nil {
		t.Fatalf("an incomplete inventory removed an AIAsset: %v", err)
	}
	got, err = store.Replace(ctx, assets[:1], true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != assets[0].ID || got[0].Properties["owner"] != "ml-team" || got[0].Properties["exposure"] != "public" {
		t.Fatalf("the second run returns the asset with its register: %+v", got)
	}
	var all v1alpha1.AIAssetList
	if err := c.List(ctx, &all); err != nil {
		t.Fatal(err)
	}
	names := map[string]*v1alpha1.AIRegister{}
	for _, a := range all.Items {
		names[a.Namespace+"/"+a.Name] = a.Spec.Register
	}
	if len(names) != 2 || names["ai/by-hand"] != nil || names["ai/endpoint-vllm-6789ab"] == nil || names["ai/endpoint-vllm-6789ab"].Owner != "ml-team" {
		t.Fatalf("want the vllm AIAsset with its register and the hand-made one (the stale and vanished ones removed), got %v", names)
	}
}

// A label someone else put on an AIAsset (kubectl label, a GitOps tool)
// stays when the inventory updates it; the labels the store manages are
// set back if they were changed.
func TestAIAssetsReplaceKeepsOtherLabels(t *testing.T) {
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(s).Build()
	store := &AIAssets{Client: c, Namespace: "cigua-system"}
	ctx := context.Background()
	assets := []domain.Asset{{ID: "endpoint-0123456789ab", Kind: domain.AssetEndpoint, Name: "vllm", Location: "ai/deployment/vllm",
		Properties: map[string]string{"namespace": "ai"}}}
	if _, err := store.Replace(ctx, assets, true); err != nil {
		t.Fatal(err)
	}
	key := client.ObjectKey{Namespace: "ai", Name: "endpoint-vllm-6789ab"}
	var a v1alpha1.AIAsset
	if err := c.Get(ctx, key, &a); err != nil {
		t.Fatal(err)
	}
	a.Labels["team"] = "payments"
	a.Labels["app.kubernetes.io/instance"] = "ai-inventory"
	a.Labels["cigua.dev/asset-kind"] = "model"
	if err := c.Update(ctx, &a); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Replace(ctx, assets, true); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, key, &a); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		v1alpha1.ManagedByLabelKey:   v1alpha1.ManagedByValue,
		"cigua.dev/asset-kind":       "endpoint",
		"team":                       "payments",
		"app.kubernetes.io/instance": "ai-inventory",
	}
	if !maps.Equal(a.Labels, want) {
		t.Fatalf("labels after an inventory run: got %v, want %v", a.Labels, want)
	}
}
