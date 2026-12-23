// Package k8s contains the operator's reconcilers (inbound adapters driven by
// the Kubernetes API). Business rules stay in core; reconcilers translate.
package k8s

import (
	"context"
	"errors"
	"fmt"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/ayege/cigua/adapters/outbound/kyverno"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

// ClusterPolicyGVK is the generated Kyverno policy kind (ImageValidatingPolicy).
var ClusterPolicyGVK = kyverno.PolicyGVK

// ScanPolicyReconciler renders each ScanPolicy into a Kyverno ClusterPolicy
// owned by it (deleted with it through garbage collection).
//
// A policy with the generated name that the ScanPolicy does not control (an
// owner reference with controller: true and its UID) is someone else's: it
// is never updated or adopted, and the ScanPolicy reports Ready=False
// NameConflict until the name is free (T8).
//
// Kyverno is optional for the operator but not for the policy: without it
// nothing enforces a ScanPolicy, so the ScanPolicy reports Ready=False
// KyvernoNotInstalled, names no generated policy, and is retried every
// minute until Kyverno is installed (ADR-0005). Once rendered, it is
// Ready only when Kyverno reports the generated policy ready; until then it
// reports Ready=False KyvernoNotReady with Kyverno's reasons.
type ScanPolicyReconciler struct {
	Client client.Client
	// policies watches the generated policies once Kyverno is installed
	// (SetupWithManager sets it).
	policies *optionalWatch
}

// Ready reasons once the spec renders.
const (
	reasonKyvernoNotInstalled = "KyvernoNotInstalled"
	reasonKyvernoNotReady     = "KyvernoNotReady"
	reasonKyvernoReady        = "KyvernoReady"
)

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
	applied, err := r.apply(ctx, &sp, desired)
	if meta.IsNoMatchError(err) {
		r.setCondition(ctx, &sp, metav1.ConditionFalse, reasonKyvernoNotInstalled, "not enforced: Kyverno is not installed (the API server does not serve "+
			ClusterPolicyGVK.GroupVersion().String()+" "+ClusterPolicyGVK.Kind+")", "")
		return ctrl.Result{RequeueAfter: blockedRetry}, nil
	}
	var stop *blocked
	if errors.As(err, &stop) {
		r.setCondition(ctx, &sp, metav1.ConditionFalse, stop.reason, stop.message, "")
		return ctrl.Result{RequeueAfter: blockedRetry}, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	if ready, why := kyvernoReady(applied); !ready {
		r.setCondition(ctx, &sp, metav1.ConditionFalse, reasonKyvernoNotReady, domain.CapFieldN("not enforced yet: Kyverno has not reported the ImageValidatingPolicy ready"+why, domain.MaxTextBytes), desired.GetName())
		return ctrl.Result{RequeueAfter: blockedRetry}, nil
	}
	r.setCondition(ctx, &sp, metav1.ConditionTrue, reasonKyvernoReady, "Kyverno reports the ImageValidatingPolicy ready", desired.GetName())
	return ctrl.Result{}, nil
}

// kyvernoReady reads the readiness Kyverno reports for a policy:
// status.conditionStatus.ready (Kyverno 1.20 sets no Ready condition) and,
// for a policy that is not ready, why: status.conditionStatus.message and
// the messages of the conditions that do not hold. A missing or malformed
// field is not ready.
func kyvernoReady(policy *unstructured.Unstructured) (bool, string) {
	if ready, _, _ := unstructured.NestedBool(policy.Object, "status", "conditionStatus", "ready"); ready {
		return true, ""
	}
	var why []string
	if m, _, _ := unstructured.NestedString(policy.Object, "status", "conditionStatus", "message"); m != "" {
		why = append(why, m)
	}
	conds, _, _ := unstructured.NestedSlice(policy.Object, "status", "conditionStatus", "conditions")
	for _, c := range conds {
		m, _ := c.(map[string]any)
		if status, _ := m["status"].(string); status != string(metav1.ConditionTrue) {
			if msg, _ := m["message"].(string); msg != "" {
				why = append(why, msg)
			}
		}
	}
	if len(why) == 0 {
		return false, ""
	}
	return false, ": " + strings.Join(why, "; ")
}

// apply creates or updates the generated policy of sp and returns it as
// stored. A no-match error means the API server does not serve its kind; a
// blocked error, that a policy with its name exists that sp does not control.
func (r *ScanPolicyReconciler) apply(ctx context.Context, sp *v1alpha1.ScanPolicy, desired *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(ClusterPolicyGVK)
	err := r.Client.Get(ctx, client.ObjectKey{Name: desired.GetName()}, existing)
	switch {
	case apierrors.IsNotFound(err):
		// The kind is cluster-scoped: a create finds no resource only when
		// its CRD was removed after the RESTMapper cached it.
		if err := notFoundAsNoMatch(ClusterPolicyGVK, r.Client.Create(ctx, desired)); err != nil {
			return nil, fmt.Errorf("create %s: %w", desired.GetName(), err)
		}
		log.FromContext(ctx).Info("created Kyverno policy", "policy", desired.GetName())
		return desired, nil
	case err != nil:
		return nil, err
	case !metav1.IsControlledBy(existing, sp):
		return nil, &blocked{reasonNameConflict, ClusterPolicyGVK.Kind + " " + existing.GetName() + " exists and is not controlled by this ScanPolicy"}
	}
	// The policy is an admission control that sp owns whole: its labels and
	// annotations are put back as rendered, like its spec, so nothing added
	// by hand changes how Kyverno reads it. (An AIAsset is a record people
	// label, and keeps their labels.)
	existing.Object["spec"] = desired.Object["spec"]
	existing.SetLabels(desired.GetLabels())
	existing.SetAnnotations(desired.GetAnnotations())
	existing.SetOwnerReferences(desired.GetOwnerReferences())
	if err := r.Client.Update(ctx, existing); err != nil {
		return nil, fmt.Errorf("update %s: %w", desired.GetName(), err)
	}
	return existing, nil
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
// renders once Kyverno is installed (optionalWatch), so that an
// edited or deleted one is put back.
func (r *ScanPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	c, err := ctrl.NewControllerManagedBy(mgr).For(&v1alpha1.ScanPolicy{}).Build(r)
	if err != nil {
		return err
	}
	r.policies = watchWhenServed(mgr, c, mgr.GetCache(), ClusterPolicyGVK,
		handler.EnqueueRequestForOwner(mgr.GetScheme(), mgr.GetRESTMapper(), &v1alpha1.ScanPolicy{}, handler.OnlyControllerOwner()))
	return nil
}

func ptr[T any](v T) *T { return &v }
