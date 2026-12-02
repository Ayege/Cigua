package k8s

import (
	"context"
	"regexp"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/thureon/thureon/adapters/present/policyreport"
	"github.com/thureon/thureon/api/v1alpha1"
	"github.com/thureon/thureon/core/app"
	"github.com/thureon/thureon/core/domain"
)

// +kubebuilder:rbac:groups=apps,resources=deployments;statefulsets,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=services;serviceaccounts;namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingresses,verbs=get;list;watch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterrolebindings,verbs=get;list;watch
// +kubebuilder:rbac:groups=serving.kserve.io,resources=inferenceservices,verbs=get;list;watch
// +kubebuilder:rbac:groups=thureon.dev,resources=aiassets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=thureon.dev,resources=agentpolicies;scanpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=wgpolicyk8s.io,resources=policyreports;clusterpolicyreports,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=get;list;watch;create;update;patch;delete

// InventoryLoop periodically discovers AI assets in the cluster, mirrors them
// as AIAsset resources and publishes posture findings as PolicyReports.
type InventoryLoop struct {
	Client   client.Client
	Discover *app.DiscoverAssets
	Posture  *app.EvaluatePosture
	Interval time.Duration
	Fallback string // namespace for assets without one (thureon-system)
}

// Start implements manager.Runnable.
func (l *InventoryLoop) Start(ctx context.Context) error {
	interval := l.Interval
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := l.RunOnce(ctx); err != nil {
			log.FromContext(ctx).Error(err, "inventory run failed")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// NeedLeaderElection implements manager.LeaderElectionRunnable.
func (l *InventoryLoop) NeedLeaderElection() bool { return true }

var nameRe = regexp.MustCompile(`[^a-z0-9-]+`)

func assetName(a domain.Asset) string {
	n := nameRe.ReplaceAllString(strings.ToLower(string(a.Kind)+"-"+a.Name), "-")
	n = strings.Trim(n, "-")
	if len(n) > 50 {
		n = n[:50]
	}
	return strings.Trim(n, "-") + "-" + a.ID[len(a.ID)-6:]
}

// RunOnce performs one discovery + posture cycle.
func (l *InventoryLoop) RunOnce(ctx context.Context) error {
	rep, err := l.Discover.Discover(ctx)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for i, a := range rep.Assets {
		ns := a.Properties["namespace"]
		if ns == "" {
			ns = l.Fallback
		}
		obj := &v1alpha1.AIAsset{ObjectMeta: metav1.ObjectMeta{Name: assetName(a), Namespace: ns,
			Labels: map[string]string{ManagedByLabelKey: "thureon", "thureon.dev/asset-kind": string(a.Kind)}},
			Spec: v1alpha1.AIAssetSpec{Kind: string(a.Kind), Name: a.Name, Location: a.Location, Digest: a.Digest, Source: a.Source, Properties: a.Properties}}
		keep[ns+"/"+obj.Name] = true
		var cur v1alpha1.AIAsset
		err := l.Client.Get(ctx, client.ObjectKeyFromObject(obj), &cur)
		switch {
		case apierrors.IsNotFound(err):
			if err := l.Client.Create(ctx, obj); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			// The register (owner, risk tier, approval) is written by people,
			// not discovered: keep it, and let posture (TH-POS-017) see it.
			reg := cur.Spec.Register
			cur.Spec, cur.Labels = obj.Spec, obj.Labels
			cur.Spec.Register = reg
			rep.Assets[i].Properties = v1alpha1.MergeRegister(a.Properties, reg)
			if err := l.Client.Update(ctx, &cur); err != nil {
				return err
			}
		}
	}
	// Remove assets that disappeared.
	var all v1alpha1.AIAssetList
	if err := l.Client.List(ctx, &all, client.MatchingLabels{ManagedByLabelKey: "thureon"}); err != nil {
		return err
	}
	for i := range all.Items {
		a := &all.Items[i]
		if !keep[a.Namespace+"/"+a.Name] {
			if err := l.Client.Delete(ctx, a); err != nil && !apierrors.IsNotFound(err) {
				return err
			}
		}
	}
	fs, err := l.Posture.Evaluate(ctx, rep.Assets)
	if err != nil {
		return err
	}
	return l.writeReports(ctx, fs)
}

var (
	prGVK  = schema.GroupVersionKind{Group: "wgpolicyk8s.io", Version: "v1alpha2", Kind: "PolicyReport"}
	cprGVK = schema.GroupVersionKind{Group: "wgpolicyk8s.io", Version: "v1alpha2", Kind: "ClusterPolicyReport"}
)

func (l *InventoryLoop) writeReports(ctx context.Context, fs []domain.Finding) error {
	for _, r := range policyreport.Render(fs, time.Now()) {
		u := &unstructured.Unstructured{Object: r}
		gvk := prGVK
		if u.GetKind() == "ClusterPolicyReport" {
			gvk = cprGVK
		}
		u.SetGroupVersionKind(gvk)
		cur := &unstructured.Unstructured{}
		cur.SetGroupVersionKind(gvk)
		err := l.Client.Get(ctx, client.ObjectKey{Namespace: u.GetNamespace(), Name: u.GetName()}, cur)
		switch {
		case apierrors.IsNotFound(err):
			if err := l.Client.Create(ctx, u); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			cur.Object["results"], cur.Object["summary"] = u.Object["results"], u.Object["summary"]
			if err := l.Client.Update(ctx, cur); err != nil {
				return err
			}
		}
	}
	return nil
}
