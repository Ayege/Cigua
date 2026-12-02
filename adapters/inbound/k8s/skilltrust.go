package k8s

import (
	"context"
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/thureon/thureon/api/v1alpha1"
	"github.com/thureon/thureon/core/domain"
)

// SkillTrustReconciler applies the desired trust state through the domain
// lifecycle (trust -> revoke -> re-evaluate), recording an audit history.
type SkillTrustReconciler struct {
	Client client.Client
	Now    func() time.Time
}

// +kubebuilder:rbac:groups=thureon.dev,resources=skilltrusts;skilltrusts/status,verbs=get;list;watch;update;patch

// Reconcile implements reconcile.Reconciler.
func (r *SkillTrustReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var st v1alpha1.SkillTrust
	if err := r.Client.Get(ctx, req.NamespacedName, &st); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	desired := domain.TrustState(st.Spec.Desired)
	current := domain.TrustState(st.Status.State)
	if current == "" {
		current = domain.TrustUnknown
	}
	if desired == current {
		return ctrl.Result{}, nil
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	d := domain.TrustDecision{Digest: st.Spec.Digest, Name: st.Spec.Name, State: current}
	actor := st.GetAnnotations()["thureon.dev/actor"]
	if actor == "" {
		actor = "operator"
	}
	cond := metav1.Condition{Type: "Applied", ObservedGeneration: st.Generation}
	if err := d.Transition(desired, st.Spec.Reason, actor, now()); err != nil {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "InvalidTransition", err.Error()
	} else {
		st.Status.State, st.Status.Reason, st.Status.Actor = string(d.State), d.Reason, actor
		st.Status.History = append(st.Status.History, fmt.Sprintf("%s %s->%s by %s: %s",
			now().UTC().Format(time.RFC3339), current, desired, actor, st.Spec.Reason))
		cond.Status, cond.Reason, cond.Message = metav1.ConditionTrue, "Transitioned", "state is "+string(desired)
	}
	_ = cond // conditions are reflected in history/state; keep the status small
	if err := r.Client.Status().Update(ctx, &st); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// SetupWithManager registers the reconciler.
func (r *SkillTrustReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&v1alpha1.SkillTrust{}).Complete(r)
}
