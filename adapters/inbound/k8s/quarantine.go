package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/ayege/cigua/api/v1alpha1"
)

// Quarantine labels (Phase 17.9, G7). The ClusterSPIFFEIDs in deploy/spire
// select agent pods only while LabelQuarantined is absent, so the SPIRE
// controller manager deletes a quarantined pod's registration entry: the
// pod gets no new SVID, and its current SVID expires within its TTL (keep it
// at 5 minutes or less). Lifting the quarantine removes the label and SPIRE
// registers the pod again. Every change is recorded as a Kubernetes Event on
// the pod (audited by the API server).
const (
	LabelAgent             = "cigua.dev/agent"
	LabelQuarantined       = "cigua.dev/quarantined"
	AnnotationQuarantineBy = "cigua.dev/quarantined-by"
)

// QuarantineReconciler keeps the quarantine label on the pods of every
// quarantined agent identity, and only on them.
type QuarantineReconciler struct {
	Client      client.Client
	TrustDomain string
	Recorder    events.EventRecorder // optional
	Now         func() time.Time
	// PolicyNamespaces are the namespaces whose AgentQuarantines count
	// (B193); empty means DefaultPolicyNamespace. The pods they label may
	// be in any namespace.
	PolicyNamespaces []string
}

// +kubebuilder:rbac:groups=cigua.dev,resources=agentquarantines,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Reconcile implements reconcile.Reconciler (single key: always all pods).
func (r *QuarantineReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	now := time.Now()
	if r.Now != nil {
		now = r.Now()
	}
	qs, err := inNamespaces(ctx, r.Client, policyNamespaces(r.PolicyNamespaces, DefaultPolicyNamespace),
		func(l *v1alpha1.AgentQuarantineList) []v1alpha1.AgentQuarantine { return l.Items })
	if err != nil {
		return ctrl.Result{}, err
	}
	live := map[string]string{} // SPIFFE id -> quarantine name
	var next time.Duration
	for _, q := range qs {
		if q.Spec.Until != "" {
			until, err := time.Parse(time.RFC3339, q.Spec.Until)
			if err == nil && !now.Before(until) {
				continue
			}
			if err == nil && (next == 0 || until.Sub(now) < next) {
				next = until.Sub(now)
			}
		}
		live[q.Spec.Agent] = q.Namespace + "/" + q.Name
	}
	var pods corev1.PodList
	if err := r.Client.List(ctx, &pods, client.MatchingLabels{LabelAgent: "true"}); err != nil {
		return ctrl.Result{}, err
	}
	for i := range pods.Items {
		p := &pods.Items[i]
		by, quarantined := live[r.spiffeID(p)]
		_, labelled := p.Labels[LabelQuarantined]
		switch {
		case quarantined && !labelled:
			if err := r.patch(ctx, p, map[string]any{LabelQuarantined: "true"}, map[string]any{AnnotationQuarantineBy: by}); err != nil {
				return ctrl.Result{}, err
			}
			r.event(p, corev1.EventTypeWarning, "Quarantined", "agent identity quarantined by "+by+"; SPIRE registration removed")
		case !quarantined && labelled:
			if err := r.patch(ctx, p, map[string]any{LabelQuarantined: nil}, map[string]any{AnnotationQuarantineBy: nil}); err != nil {
				return ctrl.Result{}, err
			}
			r.event(p, corev1.EventTypeNormal, "Released", "quarantine lifted; SPIRE registration restored")
		}
	}
	return ctrl.Result{RequeueAfter: next}, nil
}

// spiffeID is the identity the ClusterSPIFFEID template gives the pod.
func (r *QuarantineReconciler) spiffeID(p *corev1.Pod) string {
	sa := p.Spec.ServiceAccountName
	if sa == "" {
		sa = "default"
	}
	return fmt.Sprintf("spiffe://%s/ns/%s/sa/%s", r.TrustDomain, p.Namespace, sa)
}

// patch merges labels and annotations (nil removes a key).
func (r *QuarantineReconciler) patch(ctx context.Context, p *corev1.Pod, labels, annotations map[string]any) error {
	body := map[string]any{"metadata": map[string]any{"labels": labels, "annotations": annotations}}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return r.Client.Patch(ctx, p, client.RawPatch(types.MergePatchType, b))
}

func (r *QuarantineReconciler) event(p *corev1.Pod, typ, reason, msg string) {
	if r.Recorder != nil {
		r.Recorder.Eventf(p, nil, typ, reason, "Quarantine", "%s", msg)
	}
	ctrl.Log.WithName("quarantine").Info(msg, "pod", p.Namespace+"/"+p.Name)
}

// SetupWithManager watches quarantines and agent pods, funneled to one key.
func (r *QuarantineReconciler) SetupWithManager(mgr ctrl.Manager) error {
	one := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: "quarantines"}}}
	})
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorder("cigua-operator")
	}
	return ctrl.NewControllerManagedBy(mgr).Named("quarantine").
		Watches(&v1alpha1.AgentQuarantine{}, one).
		Watches(&corev1.Pod{}, one).
		Complete(r)
}
