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

	"github.com/ayege/cigua/api/v1alpha1"
)

// GuardConfigReconciler renders SecurityProfiles, GatewayPolicies and
// AgentPolicies into one ConfigMap that every cigua-guard mounts at
// --config and hot-reloads. One declaration drives the whole fleet.
type GuardConfigReconciler struct {
	Client    client.Client
	Namespace string // where the ConfigMap lives (cigua-system)
	Name      string // ConfigMap name (cigua-guard-config)
	// PolicyNamespaces are the namespaces whose objects count (B193);
	// empty means Namespace only.
	PolicyNamespaces []string
}

// +kubebuilder:rbac:groups=cigua.dev,resources=securityprofiles;gatewaypolicies;agentpolicies;agentquarantines,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update

// Reconcile implements reconcile.Reconciler (single-key: always renders all).
func (r *GuardConfigReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	data := map[string]string{}
	nss := policyNamespaces(r.PolicyNamespaces, r.Namespace)
	add := func(kind, ns, name string, obj any) error {
		b, err := yaml.Marshal(obj)
		if err != nil {
			return err
		}
		data[fmt.Sprintf("%s.%s.%s.yaml", kind, ns, name)] = string(b)
		return nil
	}
	profiles, err := inNamespaces(ctx, r.Client, nss, func(l *v1alpha1.SecurityProfileList) []v1alpha1.SecurityProfile { return l.Items })
	if err != nil {
		return ctrl.Result{}, err
	}
	for i := range profiles {
		p := clean(profiles[i].ObjectMeta)
		obj := v1alpha1.SecurityProfile{TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "SecurityProfile"}, ObjectMeta: p, Spec: profiles[i].Spec}
		if err := add("securityprofile", p.Namespace, p.Name, obj); err != nil {
			return ctrl.Result{}, err
		}
	}
	gws, err := inNamespaces(ctx, r.Client, nss, func(l *v1alpha1.GatewayPolicyList) []v1alpha1.GatewayPolicy { return l.Items })
	if err != nil {
		return ctrl.Result{}, err
	}
	for i := range gws {
		p := clean(gws[i].ObjectMeta)
		obj := v1alpha1.GatewayPolicy{TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "GatewayPolicy"}, ObjectMeta: p, Spec: gws[i].Spec}
		if err := add("gatewaypolicy", p.Namespace, p.Name, obj); err != nil {
			return ctrl.Result{}, err
		}
	}
	aps, err := inNamespaces(ctx, r.Client, nss, func(l *v1alpha1.AgentPolicyList) []v1alpha1.AgentPolicy { return l.Items })
	if err != nil {
		return ctrl.Result{}, err
	}
	for i := range aps {
		p := clean(aps[i].ObjectMeta)
		obj := v1alpha1.AgentPolicy{TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "AgentPolicy"}, ObjectMeta: p, Spec: aps[i].Spec}
		if err := add("agentpolicy", p.Namespace, p.Name, obj); err != nil {
			return ctrl.Result{}, err
		}
	}
	qs, err := inNamespaces(ctx, r.Client, nss, func(l *v1alpha1.AgentQuarantineList) []v1alpha1.AgentQuarantine { return l.Items })
	if err != nil {
		return ctrl.Result{}, err
	}
	for i := range qs {
		p := clean(qs[i].ObjectMeta)
		obj := v1alpha1.AgentQuarantine{TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "AgentQuarantine"}, ObjectMeta: p, Spec: qs[i].Spec}
		if err := add("agentquarantine", p.Namespace, p.Name, obj); err != nil {
			return ctrl.Result{}, err
		}
	}

	cm := &corev1.ConfigMap{}
	key := types.NamespacedName{Namespace: r.Namespace, Name: r.Name}
	err = r.Client.Get(ctx, key, cm)
	if apierrors.IsNotFound(err) {
		cm = &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: r.Namespace, Name: r.Name,
			Labels: map[string]string{ManagedByLabelKey: "cigua"}}, Data: data}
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
