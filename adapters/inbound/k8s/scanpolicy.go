// Package k8s contains the operator's reconcilers (inbound adapters driven by
// the Kubernetes API). Business rules stay in core; reconcilers translate.
package k8s

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/source"

	"github.com/ayege/cigua/adapters/outbound/kyverno"
	"github.com/ayege/cigua/api/v1alpha1"
)

// ClusterPolicyGVK is the generated Kyverno policy kind (ImageValidatingPolicy).
var ClusterPolicyGVK = kyverno.PolicyGVK

// ScanPolicyReconciler renders each ScanPolicy into a Kyverno ClusterPolicy
// owned by it (deleted with it through garbage collection).
//
// Kyverno is optional for the operator but not for the policy: without it
// nothing enforces a ScanPolicy, so the ScanPolicy reports Ready=False
// KyvernoNotInstalled, names no generated policy, and is retried every
// minute until Kyverno is installed (B359, ADR-0005).
type ScanPolicyReconciler struct {
	Client client.Client
	// policies watches the generated policies once Kyverno is installed
	// (SetupWithManager sets it).
	policies *optionalWatch
}

const reasonKyvernoNotInstalled = "KyvernoNotInstalled"

// +kubebuilder:rbac:groups=cigua.dev,resources=scanpolicies;scanpolicies/status,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=policies.kyverno.io,resources=imagevalidatingpolicies,verbs=get;list;watch;create;update;patch;delete

// Reconcile implements reconcile.Reconciler.
func (r *ScanPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var sp v1alpha1.ScanPolicy
	if err := r.Client.Get(ctx, req.NamespacedName, &sp); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	r.policies.start(ctx)
	rendered, err := kyverno.Render(&sp)
	if err != nil {
		r.setCondition(ctx, &sp, metav1.ConditionFalse, "InvalidSpec", err.Error(), "")
		return ctrl.Result{}, nil // spec error: wait for an update, do not requeue
	}
	desired := &unstructured.Unstructured{Object: rendered}
	desired.SetGroupVersionKind(ClusterPolicyGVK)
	desired.SetOwnerReferences([]metav1.OwnerReference{{
		APIVersion: v1alpha1.GroupVersion.String(), Kind: "ScanPolicy", Name: sp.Name, UID: sp.UID,
		Controller: ptr(true), BlockOwnerDeletion: ptr(true),
	}})
	err = r.apply(ctx, desired)
	if meta.IsNoMatchError(err) {
		r.setCondition(ctx, &sp, metav1.ConditionFalse, reasonKyvernoNotInstalled, "not enforced: Kyverno is not installed (the API server does not serve "+
			ClusterPolicyGVK.GroupVersion().String()+" "+ClusterPolicyGVK.Kind+")", "")
		return ctrl.Result{RequeueAfter: blockedRetry}, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	r.setCondition(ctx, &sp, metav1.ConditionTrue, "Rendered", "Kyverno ImageValidatingPolicy is up to date", desired.GetName())
	return ctrl.Result{}, nil
}

// apply creates or updates the generated policy. A no-match error means the
// API server does not serve its kind.
func (r *ScanPolicyReconciler) apply(ctx context.Context, desired *unstructured.Unstructured) error {
	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(ClusterPolicyGVK)
	err := r.Client.Get(ctx, client.ObjectKey{Name: desired.GetName()}, existing)
	switch {
	case apierrors.IsNotFound(err):
		err := r.Client.Create(ctx, desired)
		if apierrors.IsNotFound(err) {
			// The kind is cluster-scoped: a create finds no resource only when
			// its CRD was removed after the RESTMapper cached it.
			return &meta.NoKindMatchError{GroupKind: ClusterPolicyGVK.GroupKind(), SearchedVersions: []string{ClusterPolicyGVK.Version}}
		}
		if err != nil {
			return fmt.Errorf("create %s: %w", desired.GetName(), err)
		}
		log.FromContext(ctx).Info("created Kyverno policy", "policy", desired.GetName())
		return nil
	case err != nil:
		return err
	}
	existing.Object["spec"] = desired.Object["spec"]
	existing.SetLabels(desired.GetLabels())
	existing.SetAnnotations(desired.GetAnnotations())
	existing.SetOwnerReferences(desired.GetOwnerReferences())
	if err := r.Client.Update(ctx, existing); err != nil {
		return fmt.Errorf("update %s: %w", desired.GetName(), err)
	}
	return nil
}

func (r *ScanPolicyReconciler) setCondition(ctx context.Context, sp *v1alpha1.ScanPolicy, status metav1.ConditionStatus, reason, msg, generated string) {
	sp.Status.GeneratedPolicy = generated
	meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{
		Type: "Ready", Status: status, Reason: reason, Message: msg, ObservedGeneration: sp.Generation,
	})
	if err := r.Client.Status().Update(ctx, sp); err != nil {
		log.FromContext(ctx).Error(err, "status update failed", "scanpolicy", sp.Name)
	}
}

// SetupWithManager registers the reconciler. It watches the policies it
// renders once Kyverno is installed (optionalWatch, B358, B359), so that an
// edited or deleted one is put back.
func (r *ScanPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	c, err := ctrl.NewControllerManagedBy(mgr).For(&v1alpha1.ScanPolicy{}).Build(r)
	if err != nil {
		return err
	}
	owned := &unstructured.Unstructured{}
	owned.SetGroupVersionKind(ClusterPolicyGVK)
	r.policies = watchWhenServed(mgr, c, ClusterPolicyGVK, source.Kind[client.Object](mgr.GetCache(), owned,
		handler.EnqueueRequestForOwner(mgr.GetScheme(), mgr.GetRESTMapper(), &v1alpha1.ScanPolicy{}, handler.OnlyControllerOwner())))
	return nil
}

func ptr[T any](v T) *T { return &v }
