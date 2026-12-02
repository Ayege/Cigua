package k8s

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/yaml"

	"github.com/thureon/thureon/api/v1alpha1"
)

// GuardConfigReconciler renders SecurityProfiles, GatewayPolicies and
// AgentPolicies into one ConfigMap that every thureon-guard mounts at
// --config and hot-reloads. One declaration drives the whole fleet.
type GuardConfigReconciler struct {
	Client    client.Client
	Namespace string // where the ConfigMap lives (thureon-system)
	Name      string // ConfigMap name (thureon-guard-config)
}

// +kubebuilder:rbac:groups=thureon.dev,resources=securityprofiles;gatewaypolicies;agentpolicies;agentquarantines,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update

// Reconcile implements reconcile.Reconciler (single-key: always renders all).
func (r *GuardConfigReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	data := map[string]string{}
	add := func(kind, ns, name string, obj any) error {
		b, err := yaml.Marshal(obj)
		if err != nil {
			return err
		}
		data[fmt.Sprintf("%s.%s.%s.yaml", kind, ns, name)] = string(b)
		return nil
	}
	var profiles v1alpha1.SecurityProfileList
	if err := r.Client.List(ctx, &profiles); err != nil {
		return ctrl.Result{}, err
	}
	for i := range profiles.Items {
		p := clean(profiles.Items[i].ObjectMeta)
		obj := v1alpha1.SecurityProfile{TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SecurityProfile"}, ObjectMeta: p, Spec: profiles.Items[i].Spec}
		if err := add("securityprofile", p.Namespace, p.Name, obj); err != nil {
			return ctrl.Result{}, err
		}
	}
	var gws v1alpha1.GatewayPolicyList
	if err := r.Client.List(ctx, &gws); err != nil {
		return ctrl.Result{}, err
	}
	for i := range gws.Items {
		p := clean(gws.Items[i].ObjectMeta)
		obj := v1alpha1.GatewayPolicy{TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "GatewayPolicy"}, ObjectMeta: p, Spec: gws.Items[i].Spec}
		if err := add("gatewaypolicy", p.Namespace, p.Name, obj); err != nil {
			return ctrl.Result{}, err
		}
	}
	var aps v1alpha1.AgentPolicyList
	if err := r.Client.List(ctx, &aps); err != nil {
		return ctrl.Result{}, err
	}
	for i := range aps.Items {
		p := clean(aps.Items[i].ObjectMeta)
		obj := v1alpha1.AgentPolicy{TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "AgentPolicy"}, ObjectMeta: p, Spec: aps.Items[i].Spec}
		if err := add("agentpolicy", p.Namespace, p.Name, obj); err != nil {
			return ctrl.Result{}, err
		}
	}
	var qs v1alpha1.AgentQuarantineList
	if err := r.Client.List(ctx, &qs); err != nil {
		return ctrl.Result{}, err
	}
	for i := range qs.Items {
		p := clean(qs.Items[i].ObjectMeta)
		obj := v1alpha1.AgentQuarantine{TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "AgentQuarantine"}, ObjectMeta: p, Spec: qs.Items[i].Spec}
		if err := add("agentquarantine", p.Namespace, p.Name, obj); err != nil {
			return ctrl.Result{}, err
		}
	}

	cm := &corev1.ConfigMap{}
	key := types.NamespacedName{Namespace: r.Namespace, Name: r.Name}
	err := r.Client.Get(ctx, key, cm)
	if apierrors.IsNotFound(err) {
		cm = &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: r.Namespace, Name: r.Name,
			Labels: map[string]string{ManagedByLabelKey: "thureon"}}, Data: data}
		return ctrl.Result{}, r.Client.Create(ctx, cm)
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	if equalData(cm.Data, data) {
		return ctrl.Result{}, nil
	}
	cm.Data = data
	return ctrl.Result{}, r.Client.Update(ctx, cm)
}

// ManagedByLabelKey marks resources the operator owns.
const ManagedByLabelKey = "app.kubernetes.io/managed-by"

func clean(m metav1.ObjectMeta) metav1.ObjectMeta {
	return metav1.ObjectMeta{Name: m.Name, Namespace: m.Namespace, Labels: m.Labels}
}

func equalData(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// SetupWithManager watches all three kinds and funnels events to one key.
func (r *GuardConfigReconciler) SetupWithManager(mgr ctrl.Manager) error {
	one := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: r.Namespace, Name: r.Name}}}
	})
	return ctrl.NewControllerManagedBy(mgr).Named("guardconfig").
		Watches(&v1alpha1.SecurityProfile{}, one).
		Watches(&v1alpha1.GatewayPolicy{}, one).
		Watches(&v1alpha1.AgentPolicy{}, one).
		Watches(&v1alpha1.AgentQuarantine{}, one).
		Complete(r)
}
