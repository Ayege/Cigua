package k8s

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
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
// as AIAsset resources (through Discover's store, inventory.AIAssets) and
// publishes posture findings as PolicyReports, with the coverage gaps and
// weak settings of the policy objects (Policies).
type InventoryLoop struct {
	Client   client.Client
	Discover *app.DiscoverAssets
	Posture  *app.EvaluatePosture
	Interval time.Duration
	Fallback string // policy namespace when PolicyNamespaces is empty (cigua-system)
	// Unpublished, when set, is the number of findings the last run could
	// not publish because the API server serves no PolicyReport kind
	// (UnpublishedFindings).
	Unpublished prometheus.Gauge
	// Policies, when set, rates the policy objects in PolicyNamespaces (empty:
	// Fallback) and the run publishes the findings with the posture
	// findings (B308). A review that fails is reported by RunOnce after the
	// reports are written with the last review's findings (B456).
	Policies         PolicyReviewer
	PolicyNamespaces []string
	// ReviewFailed, when set, is 1 while the last policy review failed and
	// 0 once one ran (PolicyReviewFailed, B510).
	ReviewFailed prometheus.Gauge

	unpublished bool             // the last run skipped a report, and that was logged
	review      []domain.Finding // the findings of the last policy review that ran
	reviewed    bool             // a policy review has run since the operator started
}

// UnpublishedFindings returns the gauge for InventoryLoop.Unpublished,
// registered on reg.
func UnpublishedFindings(reg prometheus.Registerer) prometheus.Gauge {
	g := prometheus.NewGauge(prometheus.GaugeOpts{Name: "cigua_posture_findings_unpublished",
		Help: "Posture findings the last inventory run could not publish: the API server serves no PolicyReport kind (its CRD, which Kyverno installs, is missing)."})
	reg.MustRegister(g)
	return g
}

// PolicyReviewFailed returns the gauge for InventoryLoop.ReviewFailed,
// registered on reg.
func PolicyReviewFailed(reg prometheus.Registerer) prometheus.Gauge {
	g := prometheus.NewGauge(prometheus.GaugeOpts{Name: "cigua_policy_review_failed",
		Help: "1 when the last policy review of the inventory run failed (the PolicyReports keep the last review's findings), 0 when it ran."})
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

// RunOnce performs one discovery + posture cycle. Discover keeps the
// inventory through its store (the AIAssets, B214) and returns the assets
// with their register; a run in which a source failed removes no AIAsset.
func (l *InventoryLoop) RunOnce(ctx context.Context) error {
	rep, err := l.Discover.Discover(ctx)
	if err != nil {
		return err
	}
	for src, msg := range rep.SourceErrors {
		log.FromContext(ctx).Error(errors.New(msg), "inventory source failed; no AIAsset is removed in this run", "source", src)
	}
	fs, err := l.Posture.Evaluate(ctx, rep.Assets)
	if err != nil {
		return err
	}
	var reviewErr error
	if l.Policies != nil {
		// A failed review does not stop the posture reports (B456): the
		// run publishes them with the last review's findings, so no
		// weakness drops out of a report because the review could not
		// run, and returns the error for the log.
		failed := 0.0
		if pf, err := l.reviewPolicies(ctx); err != nil {
			reviewErr, failed = fmt.Errorf("policy review: %w", err), 1
		} else {
			l.review, l.reviewed = pf, true
		}
		if l.ReviewFailed != nil {
			l.ReviewFailed.Set(failed)
		}
		fs = append(fs, l.review...)
	}
	// A run without any review since the operator started cannot tell
	// which reports hold review findings, so it empties none (B449).
	prune := l.Policies == nil || l.reviewed
	return errors.Join(l.writeReports(ctx, fs, prune), reviewErr)
}

var (
	prGVK  = schema.GroupVersionKind{Group: "wgpolicyk8s.io", Version: "v1alpha2", Kind: "PolicyReport"}
	cprGVK = schema.GroupVersionKind{Group: "wgpolicyk8s.io", Version: "v1alpha2", Kind: "ClusterPolicyReport"}
)

// writeReports publishes the findings as PolicyReports: one per namespace
// and a ClusterPolicyReport for the rest. A report whose kind the API server
// does not serve is skipped, so the run still succeeds: the PolicyReport CRD
// ships with Kyverno, which is optional (B383). Its findings are counted in
// Unpublished. With prune, Cigua's reports this run wrote nothing to are
// emptied (clearReports).
func (l *InventoryLoop) writeReports(ctx context.Context, fs []domain.Finding, prune bool) error {
	unpublished := 0
	written := map[string]bool{} // namespaces written to; "" is the ClusterPolicyReport
	for _, r := range policyreport.Render(fs, time.Now()) {
		u := &unstructured.Unstructured{Object: r}
		gvk := prGVK
		if u.GetKind() == "ClusterPolicyReport" {
			gvk = cprGVK
		}
		u.SetGroupVersionKind(gvk)
		written[u.GetNamespace()] = true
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
	if prune {
		if err := l.clearReports(ctx, written); err != nil {
			return err
		}
	}
	l.noteUnpublished(ctx, unpublished)
	return nil
}

// clearReports empties Cigua's reports in the namespaces not in written:
// they have no finding left, so a fixed weakness stops showing as fail
// (B449). A report is emptied rather than deleted: the operator needs no
// delete right on reports, and the namespace still shows as checked. A
// kind the API server does not serve has no report to clear.
func (l *InventoryLoop) clearReports(ctx context.Context, written map[string]bool) error {
	for _, gvk := range []schema.GroupVersionKind{prGVK, cprGVK} {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
		err := l.Client.List(ctx, list, client.MatchingLabels{v1alpha1.ManagedByLabelKey: v1alpha1.ManagedByValue})
		if meta.IsNoMatchError(err) || apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return err
		}
		for i := range list.Items {
			r := &list.Items[i]
			if r.GetName() != policyreport.ReportName || written[r.GetNamespace()] {
				continue
			}
			if results, _, _ := unstructured.NestedSlice(r.Object, "results"); len(results) == 0 {
				continue
			}
			r.Object["results"], r.Object["summary"] = []any{}, policyreport.Summary(0)
			if err := l.Client.Update(ctx, r); err != nil && !apierrors.IsNotFound(err) {
				return err
			}
		}
	}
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
