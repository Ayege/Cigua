package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/thureon/thureon/adapters/outbound/argo"
	"github.com/thureon/thureon/api/v1alpha1"
)

// RedTeamCampaignReconciler schedules campaigns as Argo CronWorkflows (or a
// one-shot Workflow) and copies the latest finished run's report into status.
type RedTeamCampaignReconciler struct {
	Client client.Client
}

// +kubebuilder:rbac:groups=thureon.dev,resources=redteamcampaigns;redteamcampaigns/status,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=argoproj.io,resources=cronworkflows;workflows,verbs=get;list;watch;create;update;patch;delete

// Reconcile implements reconcile.Reconciler.
func (r *RedTeamCampaignReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var c v1alpha1.RedTeamCampaign
	if err := r.Client.Get(ctx, req.NamespacedName, &c); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	var obj map[string]any
	gvk := argo.WorkflowGVK
	if c.Spec.Schedule != "" {
		var err error
		if obj, err = argo.CronWorkflow(&c); err != nil {
			return ctrl.Result{}, err
		}
		gvk = argo.CronWorkflowGVK
	} else {
		obj = argo.Workflow(&c)
	}
	desired := &unstructured.Unstructured{Object: obj}
	desired.SetGroupVersionKind(gvk)
	desired.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "RedTeamCampaign",
		Name: c.Name, UID: c.UID, Controller: ptr(true), BlockOwnerDeletion: ptr(true)}})
	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(gvk)
	err := r.Client.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: desired.GetName()}, existing)
	switch {
	case apierrors.IsNotFound(err):
		if err := r.Client.Create(ctx, desired); err != nil {
			return ctrl.Result{}, fmt.Errorf("create %s: %w", gvk.Kind, err)
		}
	case err != nil:
		return ctrl.Result{}, err
	case gvk == argo.CronWorkflowGVK:
		existing.Object["spec"] = desired.Object["spec"]
		if err := r.Client.Update(ctx, existing); err != nil {
			return ctrl.Result{}, err
		}
	}
	if err := r.updateStatus(ctx, &c); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: 5 * time.Minute}, nil
}

// updateStatus reads the newest finished Workflow's "report" output parameter.
func (r *RedTeamCampaignReconciler) updateStatus(ctx context.Context, c *v1alpha1.RedTeamCampaign) error {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(argo.WorkflowGVK.GroupVersion().WithKind("WorkflowList"))
	if err := r.Client.List(ctx, list, client.InNamespace(c.Namespace), client.MatchingLabels{argo.CampaignLabel: c.Name}); err != nil {
		if meta.IsNoMatchError(err) {
			return nil // Argo not installed yet
		}
		return err
	}
	type run struct {
		finished time.Time
		phase    string
		report   string
	}
	var runs []run
	for _, wf := range list.Items {
		phase, _, _ := unstructured.NestedString(wf.Object, "status", "phase")
		if phase != "Succeeded" && phase != "Failed" {
			continue
		}
		fin, _, _ := unstructured.NestedString(wf.Object, "status", "finishedAt")
		t, _ := time.Parse(time.RFC3339, fin)
		nodes, _, _ := unstructured.NestedMap(wf.Object, "status", "nodes")
		rep := ""
		for _, n := range nodes {
			params, _, _ := unstructured.NestedSlice(n.(map[string]any), "outputs", "parameters")
			for _, p := range params {
				pm := p.(map[string]any)
				if pm["name"] == "report" {
					rep, _ = pm["value"].(string)
				}
			}
		}
		runs = append(runs, run{finished: t, phase: phase, report: rep})
	}
	if len(runs) == 0 {
		return nil
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].finished.After(runs[j].finished) })
	latest := runs[0]
	var rep struct {
		Risk      int  `json:"risk"`
		Passed    bool `json:"passed"`
		Attempted int  `json:"attempted"`
		Succeeded int  `json:"succeeded"`
	}
	cond := metav1.Condition{Type: "LastRunSucceeded", ObservedGeneration: c.Generation}
	if err := json.Unmarshal([]byte(latest.report), &rep); err != nil {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "NoReport", "workflow "+latest.phase+" without a readable report"
	} else {
		c.Status.RiskScore, c.Status.Passed = &rep.Risk, &rep.Passed
		c.Status.Attempted, c.Status.Succeeded = rep.Attempted, rep.Succeeded
		cond.Status, cond.Reason = metav1.ConditionTrue, "Reported"
		if !rep.Passed {
			cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "GateFailed", fmt.Sprintf("risk score %d failed the gate", rep.Risk)
		}
	}
	lr := metav1.NewTime(latest.finished)
	c.Status.LastRun = &lr
	meta.SetStatusCondition(&c.Status.Conditions, cond)
	return r.Client.Status().Update(ctx, c)
}

// SetupWithManager registers the reconciler.
func (r *RedTeamCampaignReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&v1alpha1.RedTeamCampaign{}).Complete(r)
}
