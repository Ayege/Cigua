package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ayege/cigua/adapters/outbound/argo"
	"github.com/ayege/cigua/api/v1alpha1"
)

// RedTeamCampaignReconciler schedules campaigns as Argo CronWorkflows (or a
// one-shot Workflow, run again when the spec changes) and copies the latest
// finished run's report into status.
type RedTeamCampaignReconciler struct {
	Client client.Client
}

// +kubebuilder:rbac:groups=cigua.dev,resources=redteamcampaigns;redteamcampaigns/status,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=argoproj.io,resources=cronworkflows;workflows,verbs=get;list;watch;create;update;patch;delete

// Reconcile implements reconcile.Reconciler.
func (r *RedTeamCampaignReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var c v1alpha1.RedTeamCampaign
	if err := r.Client.Get(ctx, req.NamespacedName, &c); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	// A campaign is in one of two modes: scheduled (a CronWorkflow) or
	// one-shot (a Workflow), chosen by spec.schedule. Both are named
	// argo.Name(c). Reconcile drives the mode's object to the spec and
	// removes the other mode's object, so a schedule change never leaves an
	// orphaned CronWorkflow running.
	var obj map[string]any
	gvk, stale := argo.WorkflowGVK, argo.CronWorkflowGVK
	if c.Spec.Schedule != "" {
		var err error
		if obj, err = argo.CronWorkflow(&c); err != nil {
			return ctrl.Result{}, err
		}
		gvk, stale = argo.CronWorkflowGVK, argo.WorkflowGVK
	} else {
		obj = argo.Workflow(&c)
	}
	desired := &unstructured.Unstructured{Object: obj}
	desired.SetGroupVersionKind(gvk)
	desired.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "RedTeamCampaign",
		Name: c.Name, UID: c.UID, Controller: ptr(true), BlockOwnerDeletion: ptr(true)}})
	desired.SetAnnotations(map[string]string{GenerationAnnotation: strconv.FormatInt(c.Generation, 10)})
	if gvk == argo.WorkflowGVK {
		// Scheduled -> one-shot: stop the schedule. (One-shot -> scheduled
		// keeps the finished run: its report is still the latest result.)
		if err := r.deleteOwned(ctx, &c, stale, desired.GetName()); err != nil {
			return ctrl.Result{}, err
		}
	}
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
		existing.SetAnnotations(mergeAnnotations(existing.GetAnnotations(), desired.GetAnnotations()))
		if err := r.Client.Update(ctx, existing); err != nil {
			return ctrl.Result{}, err
		}
	case existing.GetAnnotations()[GenerationAnnotation] == "" && isOwnedBy(existing, &c):
		// Rendered before generations were recorded: adopt it as current
		// rather than re-running every campaign on upgrade.
		existing.SetAnnotations(mergeAnnotations(existing.GetAnnotations(), desired.GetAnnotations()))
		if err := r.Client.Update(ctx, existing); err != nil {
			return ctrl.Result{}, err
		}
	case existing.GetAnnotations()[GenerationAnnotation] != desired.GetAnnotations()[GenerationAnnotation]:
		// A Workflow cannot be changed once it runs: a one-shot campaign
		// whose spec changed runs again. Delete now, create on the requeue
		// (the old Workflow may hold finalizers for a while).
		if !isOwnedBy(existing, &c) {
			return ctrl.Result{}, fmt.Errorf("workflow %s/%s is not owned by campaign %s", c.Namespace, existing.GetName(), c.Name)
		}
		if err := r.Client.Delete(ctx, existing, client.PropagationPolicy(metav1.DeletePropagationBackground)); client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: 2 * time.Second}, nil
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

// GenerationAnnotation records the campaign generation an Argo object was
// rendered from.
const GenerationAnnotation = "cigua.dev/campaign-generation"

// deleteOwned deletes the campaign's object of kind gvk named name, if one
// exists and this campaign controls it.
func (r *RedTeamCampaignReconciler) deleteOwned(ctx context.Context, c *v1alpha1.RedTeamCampaign, gvk schema.GroupVersionKind, name string) error {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(gvk)
	if err := r.Client.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: name}, obj); err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return nil
		}
		return err
	}
	if !isOwnedBy(obj, c) {
		return nil
	}
	return client.IgnoreNotFound(r.Client.Delete(ctx, obj, client.PropagationPolicy(metav1.DeletePropagationBackground)))
}

func isOwnedBy(obj *unstructured.Unstructured, c *v1alpha1.RedTeamCampaign) bool {
	for _, o := range obj.GetOwnerReferences() {
		if o.UID == c.UID && o.Controller != nil && *o.Controller {
			return true
		}
	}
	return false
}

func mergeAnnotations(have, set map[string]string) map[string]string {
	out := make(map[string]string, len(have)+len(set))
	for k, v := range have {
		out[k] = v
	}
	for k, v := range set {
		out[k] = v
	}
	return out
}

// SetupWithManager registers the reconciler.
func (r *RedTeamCampaignReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&v1alpha1.RedTeamCampaign{}).Complete(r)
}
