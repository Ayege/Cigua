package inventory

import (
	"context"
	"maps"
	"regexp"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// labelAssetKind names an asset's kind: on a workload, to classify it, and
// on the AIAsset written for it.
const labelAssetKind = "cigua.dev/asset-kind"

// AIAssets keeps the inventory as AIAsset resources, labelled as the
// operator's (ports.AssetStore). The register on an AIAsset is written
// by people, not discovered: Replace keeps it and returns it in the asset's
// properties, so posture sees it (CG-POS-017). Replace sets the two labels
// it manages and keeps every other label and annotation, so one that a
// person or a GitOps tool put on the AIAsset is not erased.
type AIAssets struct {
	Client client.Client
	// Namespace holds the assets whose "namespace" property is empty (cloud
	// and file assets).
	Namespace string
}

var _ ports.AssetStore = (*AIAssets)(nil)

// Replace implements ports.AssetStore.
func (s *AIAssets) Replace(ctx context.Context, assets []domain.Asset, complete bool) ([]domain.Asset, error) {
	out := make([]domain.Asset, len(assets))
	keep := map[client.ObjectKey]bool{}
	for i, a := range assets {
		ns := a.Properties[propNamespace]
		if ns == "" {
			ns = s.Namespace
		}
		obj := &v1alpha1.AIAsset{ObjectMeta: metav1.ObjectMeta{Name: assetName(a), Namespace: ns,
			Labels: map[string]string{v1alpha1.ManagedByLabelKey: v1alpha1.ManagedByValue, labelAssetKind: string(a.Kind)}},
			Spec: v1alpha1.AIAssetSpec{Kind: string(a.Kind), Name: a.Name, Location: a.Location, Digest: a.Digest, Source: a.Source, Properties: a.Properties}}
		key := client.ObjectKeyFromObject(obj)
		keep[key] = true
		out[i] = a
		var cur v1alpha1.AIAsset
		err := s.Client.Get(ctx, key, &cur)
		switch {
		case apierrors.IsNotFound(err):
			if err := s.Client.Create(ctx, obj); err != nil {
				return nil, err
			}
		case err != nil:
			return nil, err
		default:
			reg := cur.Spec.Register
			cur.Spec = obj.Spec
			cur.Spec.Register = reg
			if cur.Labels == nil {
				cur.Labels = map[string]string{}
			}
			maps.Copy(cur.Labels, obj.Labels)
			out[i].Properties = v1alpha1.MergeRegister(a.Properties, reg)
			if err := s.Client.Update(ctx, &cur); err != nil {
				return nil, err
			}
		}
	}
	if !complete {
		return out, nil
	}
	// Remove the assets that vanished.
	var all v1alpha1.AIAssetList
	if err := s.Client.List(ctx, &all, client.MatchingLabels{v1alpha1.ManagedByLabelKey: v1alpha1.ManagedByValue}); err != nil {
		return nil, err
	}
	for i := range all.Items {
		a := &all.Items[i]
		if !keep[client.ObjectKeyFromObject(a)] {
			if err := s.Client.Delete(ctx, a); err != nil && !apierrors.IsNotFound(err) {
				return nil, err
			}
		}
	}
	return out, nil
}

var nameRe = regexp.MustCompile(`[^a-z0-9-]+`)

// assetName is the AIAsset name of a: its kind and name, cut to 50
// characters, and the end of its id.
func assetName(a domain.Asset) string {
	n := nameRe.ReplaceAllString(strings.ToLower(string(a.Kind)+"-"+a.Name), "-")
	n = strings.Trim(n, "-")
	if len(n) > 50 {
		n = n[:50]
	}
	return strings.Trim(n, "-") + "-" + a.ID[len(a.ID)-6:]
}
