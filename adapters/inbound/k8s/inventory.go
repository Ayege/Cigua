package k8s

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/ayege/cigua/adapters/present/policyreport"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// +kubebuilder:rbac:groups=apps,resources=deployments;statefulsets,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=services;serviceaccounts;namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingresses,verbs=get;list;watch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterrolebindings,verbs=get;list;watch
// +kubebuilder:rbac:groups=serving.kserve.io,resources=inferenceservices,verbs=get;list;watch
// +kubebuilder:rbac:groups=cigua.dev,resources=aiassets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cigua.dev,resources=agentpolicies;scanpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=wgpolicyk8s.io,resources=policyreports;clusterpolicyreports,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=get;list;watch;create;update;patch;delete

// InventoryLoop periodically discovers AI assets in the cluster, mirrors them
// as AIAsset resources and publishes posture findings as PolicyReports, with
// the coverage gaps and weak settings of the policy objects (Policies).
type InventoryLoop struct {
	Client   client.Client
	Discover *app.DiscoverAssets
	Posture  *app.EvaluatePosture
	Interval time.Duration
	Fallback string // namespace for assets without one (cigua-system)
	// Unpublished, when set, is the number of findings the last run could
	// not publish because the API server serves no PolicyReport kind
	// (UnpublishedFindings).
	Unpublished prometheus.Gauge
	// Policies, when set, rates the policy objects in PolicyNamespaces (empty:
	// Fallback) and the run publishes the findings with the posture
	// findings (B308).
	Policies         PolicyReviewer
	PolicyNamespaces []string

	unpublished bool // the last run skipped a report, and that was logged
}

// UnpublishedFindings returns the gauge for InventoryLoop.Unpublished,
// registered on reg.
func UnpublishedFindings(reg prometheus.Registerer) prometheus.Gauge {
	g := prometheus.NewGauge(prometheus.GaugeOpts{Name: "cigua_posture_findings_unpublished",
		Help: "Posture findings the last inventory run could not publish: the API server serves no PolicyReport kind (its CRD, which Kyverno installs, is missing)."})
	reg.MustRegister(g)
	return g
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
			Labels: map[string]string{ManagedByLabelKey: ManagedByValue, "cigua.dev/asset-kind": string(a.Kind)}},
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
			// not discovered: keep it, and let posture (CG-POS-017) see it.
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
	if err := l.Client.List(ctx, &all, client.MatchingLabels{ManagedByLabelKey: ManagedByValue}); err != nil {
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
	if l.Policies != nil {
		pf, err := l.reviewPolicies(ctx)
		if err != nil {
			return err
		}
		fs = append(fs, pf...)
	}
	return l.writeReports(ctx, fs)
}

var (
	prGVK  = schema.GroupVersionKind{Group: "wgpolicyk8s.io", Version: "v1alpha2", Kind: "PolicyReport"}
	cprGVK = schema.GroupVersionKind{Group: "wgpolicyk8s.io", Version: "v1alpha2", Kind: "ClusterPolicyReport"}
)

// writeReports publishes the findings as PolicyReports: one per namespace
// and a ClusterPolicyReport for the rest. A report whose kind the API server
// does not serve is skipped, so the run still succeeds: the PolicyReport CRD
// ships with Kyverno, which is optional (B383). Its findings are counted in
// Unpublished.
func (l *InventoryLoop) writeReports(ctx context.Context, fs []domain.Finding) error {
	unpublished := 0
	for _, r := range policyreport.Render(fs, time.Now()) {
		u := &unstructured.Unstructured{Object: r}
		gvk := prGVK
		if u.GetKind() == "ClusterPolicyReport" {
			gvk = cprGVK
		}
		u.SetGroupVersionKind(gvk)
		err := l.writeReport(ctx, u)
		if meta.IsNoMatchError(err) {
			results, _ := r["results"].([]any) // as policyreport.Render built it
			unpublished += len(results)
			continue
		}
		if err != nil {
			return err
		}
	}
	l.noteUnpublished(ctx, unpublished)
	return nil
}

// writeReport creates or updates one report. A no-match error means the API
// server does not serve its kind.
func (l *InventoryLoop) writeReport(ctx context.Context, u *unstructured.Unstructured) error {
	cur := &unstructured.Unstructured{}
	cur.SetGroupVersionKind(u.GroupVersionKind())
	err := l.Client.Get(ctx, client.ObjectKeyFromObject(u), cur)
	switch {
	case apierrors.IsNotFound(err):
		// The run found what it reports in this namespace, so a create that
		// finds no resource means the CRD was removed after the RESTMapper
		// cached the kind.
		return notFoundAsNoMatch(u.GroupVersionKind(), l.Client.Create(ctx, u))
	case err != nil:
		return err
	}
	cur.Object["results"], cur.Object["summary"] = u.Object["results"], u.Object["summary"]
	return l.Client.Update(ctx, cur)
}

// noteUnpublished records the n findings a run could not publish: in the
// gauge, and in a log line when publishing stops and when it resumes.
func (l *InventoryLoop) noteUnpublished(ctx context.Context, n int) {
	if l.Unpublished != nil {
		l.Unpublished.Set(float64(n))
	}
	switch {
	case n > 0 && !l.unpublished:
		log.FromContext(ctx).Info("posture findings not published: the PolicyReport kind (wgpolicyk8s.io/v1alpha2) is not served; "+
			"its CRD ships with Kyverno; they are published once it is installed", "findings", n)
	case n == 0 && l.unpublished:
		log.FromContext(ctx).Info("posture findings are published as PolicyReports again")
	}
	l.unpublished = n > 0
}
