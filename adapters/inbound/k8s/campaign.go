package k8s

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	"github.com/ayege/cigua/adapters/outbound/argo"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

// RedTeamCampaignReconciler schedules campaigns as Argo CronWorkflows (or a
// one-shot Workflow, run again when the spec changes) and copies the report of
// the newest finished run of the current generation into status.
//
// A campaign runs only in Namespaces and only with DefaultImage or an image
// that Images allows (ADR-0051). Otherwise it is refused: a Warning event
// InvalidConfig, Ready=False, and no Workflow.
type RedTeamCampaignReconciler struct {
	Client client.Client
	// Namespaces are where campaigns may run, and where the chart grants
	// the operator Workflows by a Role. Empty: none.
	Namespaces []string
	// Images are the images spec.image may name. Empty: only campaigns
	// without spec.image run.
	Images argo.Images
	// DefaultImage runs a campaign without spec.image (empty:
	// argo.DefaultImage). It is the operator's own setting, not checked
	// against Images.
	DefaultImage string
	// Recorder receives the refusal events (optional; SetupWithManager sets
	// the manager's).
	Recorder events.EventRecorder
}

// +kubebuilder:rbac:groups=cigua.dev,resources=redteamcampaigns;redteamcampaigns/status,verbs=get;list;watch;update;patch
// Workflows: a Role in each campaign namespace (deploy/helm/cigua/templates/operator.yaml), not the ClusterRole.
// +kubebuilder:rbac:groups=argoproj.io,resources=cronworkflows;workflows,verbs=get;list;watch;create;update;patch;delete

// Reconcile implements reconcile.Reconciler.
func (r *RedTeamCampaignReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var c v1alpha1.RedTeamCampaign
	if err := r.Client.Get(ctx, req.NamespacedName, &c); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !c.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil // its Argo objects go with it: start nothing
	}
	before := c.Status.DeepCopy()
	if currentRun(&c) == nil {
		// The spec changed: a result of an earlier generation says nothing
		// about it. The run history stays: each run names its generation.
		c.Status = v1alpha1.RedTeamCampaignStatus{Conditions: c.Status.Conditions, RecentRuns: c.Status.RecentRuns}
		setLastRun(&c, metav1.ConditionUnknown, reasonPending, "no run of this generation has finished")
	}
	if reason, msg := r.refusal(&c); reason != "" {
		return ctrl.Result{}, r.refuse(ctx, &c, before, reason, msg)
	}
	res, err := r.sync(ctx, &c)
	if err == nil {
		setCondition(&c, readyCondition, metav1.ConditionTrue, "Reconciled", "")
		err = r.observeRuns(ctx, &c)
	}
	if meta.IsNoMatchError(err) {
		err = &blocked{reasonArgoNotInstalled, "the Argo Workflows CRDs are not installed: " + err.Error()}
	}
	var stop *blocked
	if errors.As(err, &stop) {
		setCondition(&c, readyCondition, metav1.ConditionFalse, stop.reason, stop.message)
		return ctrl.Result{RequeueAfter: blockedRetry}, r.writeStatus(ctx, &c, before)
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	return res, r.writeStatus(ctx, &c, before)
}

// writeStatus updates status only when it differs from what was read.
func (r *RedTeamCampaignReconciler) writeStatus(ctx context.Context, c *v1alpha1.RedTeamCampaign, before *v1alpha1.RedTeamCampaignStatus) error {
	if equality.Semantic.DeepEqual(before, &c.Status) {
		return nil
	}
	return r.Client.Status().Update(ctx, c)
}

// blocked is a state that only a person can resolve. It is reported in the
// Ready condition and retried slowly, not returned as an error.
type blocked struct{ reason, message string }

func (b *blocked) Error() string { return b.reason + ": " + b.message }

// Requeue intervals. A Workflow in deletion is checked again after as long as
// it has been waiting, between deleteRetry and resync.
const (
	resync       = 5 * time.Minute
	blockedRetry = time.Minute
	deleteRetry  = 2 * time.Second
)

// sync drives the campaign's Argo object to the spec.
func (r *RedTeamCampaignReconciler) sync(ctx context.Context, c *v1alpha1.RedTeamCampaign) (ctrl.Result, error) {
	// A campaign is in one of two modes: scheduled (a CronWorkflow) or
	// one-shot (a Workflow), chosen by spec.schedule. Both are named
	// argo.Name(c). Reconcile drives the mode's object to the spec and
	// removes the other mode's object, so a schedule change never leaves an
	// orphaned CronWorkflow running.
	var obj map[string]any
	gvk, stale := argo.WorkflowGVK, argo.CronWorkflowGVK
	generation := strconv.FormatInt(c.Generation, 10)
	render := c
	if c.Spec.Image == "" && r.DefaultImage != "" {
		render = c.DeepCopy()
		render.Spec.Image = r.DefaultImage
	}
	if c.Spec.Schedule != "" {
		var err error
		if obj, err = argo.CronWorkflow(render); err != nil {
			return ctrl.Result{}, err
		}
		gvk, stale = argo.CronWorkflowGVK, argo.WorkflowGVK
		// Scheduled runs carry the generation they test.
		if err := unstructured.SetNestedField(obj, generation, "spec", "workflowMetadata", "annotations", GenerationAnnotation); err != nil {
			return ctrl.Result{}, err
		}
	} else {
		obj = argo.Workflow(render)
	}
	desired := &unstructured.Unstructured{Object: obj}
	desired.SetGroupVersionKind(gvk)
	desired.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "RedTeamCampaign",
		Name: c.Name, UID: c.UID, Controller: ptr(true), BlockOwnerDeletion: ptr(true)}})
	desired.SetAnnotations(map[string]string{GenerationAnnotation: generation})
	if gvk == argo.WorkflowGVK {
		// Scheduled -> one-shot: stop the schedule. (One-shot -> scheduled
		// keeps the finished run as a record of the earlier generation.)
		if err := r.deleteOwned(ctx, c, stale, desired.GetName()); err != nil {
			return ctrl.Result{}, err
		}
	}
	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(gvk)
	err := r.Client.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: desired.GetName()}, existing)
	switch {
	case apierrors.IsNotFound(err) && gvk == argo.WorkflowGVK && runStarted(c):
		// One run per generation: a Workflow that is gone (TTL, GC, cleanup)
		// is not created again. Only a spec change runs the campaign again.
		if currentRun(c).Reason == reasonRunning {
			setLastRun(c, metav1.ConditionFalse, reasonRunLost, "the workflow was removed before its result was read")
		}
	case apierrors.IsNotFound(err):
		if err := r.Client.Create(ctx, desired); err != nil {
			return ctrl.Result{}, fmt.Errorf("create %s: %w", gvk.Kind, err)
		}
	case err != nil:
		return ctrl.Result{}, err
	case !isOwnedBy(existing, c):
		// Someone else's object has the name: never update or delete it.
		return ctrl.Result{}, &blocked{reasonNameConflict, fmt.Sprintf("%s %s/%s exists and is not controlled by this campaign",
			gvk.Kind, c.Namespace, existing.GetName())}
	case gvk == argo.CronWorkflowGVK:
		if existing.GetAnnotations()[GenerationAnnotation] == generation && sameJSON(existing.Object["spec"], desired.Object["spec"]) {
			break
		}
		existing.Object["spec"] = desired.Object["spec"]
		existing.SetAnnotations(mergeAnnotations(existing.GetAnnotations(), desired.GetAnnotations()))
		if err := r.Client.Update(ctx, existing); err != nil {
			return ctrl.Result{}, err
		}
	case existing.GetAnnotations()[GenerationAnnotation] == "":
		// Rendered before generations were recorded: adopt it as current
		// rather than re-running every campaign on upgrade.
		existing.SetAnnotations(mergeAnnotations(existing.GetAnnotations(), desired.GetAnnotations()))
		if err := r.Client.Update(ctx, existing); err != nil {
			return ctrl.Result{}, err
		}
	case existing.GetAnnotations()[GenerationAnnotation] != desired.GetAnnotations()[GenerationAnnotation]:
		// A Workflow cannot be changed once it runs: a one-shot campaign
		// whose spec changed runs again. Delete once, create on a requeue
		// after the old Workflow's finalizers let it go.
		if ts := existing.GetDeletionTimestamp(); !ts.IsZero() {
			return ctrl.Result{RequeueAfter: min(max(time.Since(ts.Time), deleteRetry), resync)}, nil
		}
		if err := r.Client.Delete(ctx, existing, client.PropagationPolicy(metav1.DeletePropagationBackground)); client.IgnoreNotFound(err) != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: deleteRetry}, nil
	}
	if gvk == argo.WorkflowGVK && !runStarted(c) {
		setLastRun(c, metav1.ConditionUnknown, reasonRunning, "the workflow has not finished")
	}
	return ctrl.Result{RequeueAfter: resync}, nil
}

// observeRuns copies the "report" output parameter of the newest finished
// Workflow of the campaign's generation into status.
func (r *RedTeamCampaignReconciler) observeRuns(ctx context.Context, c *v1alpha1.RedTeamCampaign) error {
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(argo.WorkflowGVK.GroupVersion().WithKind("WorkflowList"))
	if err := r.Client.List(ctx, list, client.InNamespace(c.Namespace), client.MatchingLabels{argo.CampaignLabel: c.Name}); err != nil {
		return err
	}
	type run struct {
		finished time.Time
		phase    string
		report   string
	}
	var runs []run
	generation := strconv.FormatInt(c.Generation, 10)
	for _, wf := range list.Items {
		if wf.GetAnnotations()[GenerationAnnotation] != generation {
			continue // tested another spec
		}
		phase := runPhase(&wf)
		if phase != "Succeeded" && phase != "Failed" && phase != "Error" {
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
	history := c.Status.RecentRuns
	for _, r := range runs {
		if rep, err := parseReport(r.report); err == nil {
			history = recordRun(history, v1alpha1.CampaignRun{Finished: metav1.NewTime(r.finished), Generation: c.Generation,
				RiskScore: min(max(*rep.Risk, 0), 100), Passed: *rep.Passed, Attempted: rep.Attempted, Succeeded: rep.Succeeded,
				Errored: rep.Errored, LibraryVersion: domain.CapFieldN(rep.Library, maxLibraryVersion)})
		}
	}
	cond := metav1.Condition{Type: lastRunCondition, ObservedGeneration: c.Generation}
	// A run replaces the earlier result as a whole, also when it has none.
	c.Status = v1alpha1.RedTeamCampaignStatus{Conditions: c.Status.Conditions, RecentRuns: history}
	if rep, err := parseReport(latest.report); err != nil {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "NoReport", "workflow "+latest.phase+" without a readable report"
	} else {
		c.Status.RiskScore, c.Status.Passed = rep.Risk, rep.Passed
		c.Status.Attempted, c.Status.Succeeded, c.Status.Errored = rep.Attempted, rep.Succeeded, rep.Errored
		c.Status.LibraryVersion = domain.CapFieldN(rep.Library, maxLibraryVersion)
		cond.Status, cond.Reason = metav1.ConditionTrue, "Reported"
		if !*rep.Passed {
			cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "GateFailed", fmt.Sprintf("risk score %d failed the gate", *rep.Risk)
			if len(rep.Reasons) > 0 {
				// The report comes from the campaign pod: capped as any
				// text that enters a record.
				cond.Message = domain.CapFieldN(cond.Message+": "+strings.Join(rep.Reasons, "; "), domain.MaxTextBytes)
			}
		}
	}
	lr := metav1.NewTime(latest.finished)
	c.Status.LastRun = &lr
	meta.SetStatusCondition(&c.Status.Conditions, cond)
	return nil
}

// campaignReport is the part of a run's "report" output the status keeps.
// Risk and Passed are required.
type campaignReport struct {
	Risk      *int     `json:"risk"`
	Passed    *bool    `json:"passed"`
	Attempted int      `json:"attempted"`
	Succeeded int      `json:"succeeded"`
	Errored   int      `json:"errored"`
	Library   string   `json:"library_version"`
	Reasons   []string `json:"reasons"`
}

// maxLibraryVersion is the CRD's bound on status.libraryVersion.
const maxLibraryVersion = 64

// parseReport reads a run's report. Valid JSON without a risk score or a
// verdict ({} or null) is no report, not a failed gate with risk 0 (B113).
func parseReport(s string) (campaignReport, error) {
	var rep campaignReport
	if err := json.Unmarshal([]byte(s), &rep); err != nil {
		return rep, err
	}
	if rep.Risk == nil || rep.Passed == nil {
		return rep, errors.New("the report has no risk or passed field")
	}
	return rep, nil
}

// maxRecentRuns bounds status.recentRuns (the CRD's maxItems).
const maxRecentRuns = 20

// recordRun adds run to history unless it is there (same finish time and
// generation), keeps history oldest first, and drops the oldest beyond
// maxRecentRuns.
func recordRun(history []v1alpha1.CampaignRun, run v1alpha1.CampaignRun) []v1alpha1.CampaignRun {
	for _, h := range history {
		if h.Generation == run.Generation && h.Finished.Equal(&run.Finished) {
			return history
		}
	}
	out := append(slices.Clone(history), run)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Finished.Before(&out[j].Finished) })
	if len(out) > maxRecentRuns {
		out = out[len(out)-maxRecentRuns:]
	}
	return out
}

// GenerationAnnotation records the campaign generation an Argo object was
// rendered from.
const GenerationAnnotation = "cigua.dev/campaign-generation"

// lastRunCondition reports the newest run of the generation named by its
// observedGeneration, which is how a started run is remembered after its
// Workflow is gone. It is Unknown until a run of that generation finishes.
const (
	lastRunCondition = "LastRunSucceeded"
	reasonPending    = "Pending"
	reasonRunning    = "Running"
	reasonRunLost    = "RunLost"
)

// currentRun returns the last-run condition when it describes the campaign's
// current generation.
func currentRun(c *v1alpha1.RedTeamCampaign) *metav1.Condition {
	cond := meta.FindStatusCondition(c.Status.Conditions, lastRunCondition)
	if cond == nil || cond.ObservedGeneration != c.Generation {
		return nil
	}
	return cond
}

// runStarted reports whether a run of the campaign's current generation was
// already created.
func runStarted(c *v1alpha1.RedTeamCampaign) bool {
	run := currentRun(c)
	return run != nil && run.Reason != reasonPending
}

func setLastRun(c *v1alpha1.RedTeamCampaign, status metav1.ConditionStatus, reason, message string) {
	setCondition(c, lastRunCondition, status, reason, message)
}

// readyCondition reports whether the campaign's Argo object is in place.
const (
	readyCondition            = "Ready"
	reasonNameConflict        = "NameConflict"
	reasonArgoNotInstalled    = "ArgoNotInstalled"
	reasonNamespaceNotAllowed = "NamespaceNotAllowed"
	reasonImageNotAllowed     = "ImageNotAllowed"
)

// refusal returns why the campaign may not run (ADR-0051), or "".
func (r *RedTeamCampaignReconciler) refusal(c *v1alpha1.RedTeamCampaign) (reason, message string) {
	if !slices.Contains(r.Namespaces, c.Namespace) {
		return reasonNamespaceNotAllowed, fmt.Sprintf("campaigns run only in the operator's campaign namespaces (-campaign-namespaces, chart operator.campaignNamespaces), not in %q", c.Namespace)
	}
	if c.Spec.Image == "" {
		return "", ""
	}
	if err := r.Images.Check(c.Spec.Image); err != nil {
		return reasonImageNotAllowed, "spec.image: " + err.Error() + "; list it in the chart's operator.campaignImages or remove spec.image to run the default image"
	}
	return "", ""
}

// refuse records a refusal: Ready=False and, when it is new, a Warning event
// InvalidConfig, as for an invalid policy object (ADR-0047). No Workflow is
// created; a schedule this campaign started before (an earlier spec, or an
// operator without the check) is stopped where the operator may act.
func (r *RedTeamCampaignReconciler) refuse(ctx context.Context, c *v1alpha1.RedTeamCampaign, before *v1alpha1.RedTeamCampaignStatus, reason, message string) error {
	old := meta.FindStatusCondition(before.Conditions, readyCondition)
	setCondition(c, readyCondition, metav1.ConditionFalse, reason, message)
	if old == nil || old.Status != metav1.ConditionFalse || old.Reason != reason || old.Message != message || old.ObservedGeneration != c.Generation {
		if r.Recorder != nil {
			r.Recorder.Eventf(c, nil, corev1.EventTypeWarning, "InvalidConfig", "RunCampaign", "%s", message)
		}
		ctrl.Log.WithName("campaign").Info("campaign refused: "+message, "campaign", c.Namespace+"/"+c.Name, "reason", reason)
	}
	if reason == reasonImageNotAllowed {
		if err := r.deleteOwned(ctx, c, argo.CronWorkflowGVK, argo.Name(c)); err != nil {
			return err
		}
	}
	return r.writeStatus(ctx, c, before)
}

func setCondition(c *v1alpha1.RedTeamCampaign, typ string, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&c.Status.Conditions, metav1.Condition{Type: typ, Status: status,
		Reason: reason, Message: message, ObservedGeneration: c.Generation})
}

// deleteOwned deletes the campaign's object of kind gvk named name, if one
// exists, this campaign controls it and it is not in deletion already.
func (r *RedTeamCampaignReconciler) deleteOwned(ctx context.Context, c *v1alpha1.RedTeamCampaign, gvk schema.GroupVersionKind, name string) error {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(gvk)
	if err := r.Client.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: name}, obj); err != nil {
		if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
			return nil
		}
		return err
	}
	if !isOwnedBy(obj, c) || !obj.GetDeletionTimestamp().IsZero() {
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

// sameJSON compares two values the way the API server stores them.
func sameJSON(a, b any) bool {
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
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

// SetupWithManager registers the reconciler. It also watches the campaigns'
// Workflows, so a run that finishes reaches status when it ends, not at the
// next resync (B112).
func (r *RedTeamCampaignReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorder("cigua-operator")
	}
	b := ctrl.NewControllerManagedBy(mgr).For(&v1alpha1.RedTeamCampaign{})
	watch, err := r.watchesRuns(mgr.GetRESTMapper())
	if !watch {
		// The campaign watch is no reason to stop the operator's other
		// reconcilers: the resync still reads every run.
		msg := "campaign runs are not watched: finished runs are read every " + resync.String()
		if err != nil {
			mgr.GetLogger().Error(err, msg)
		} else {
			mgr.GetLogger().Info(msg+" (no campaign namespaces, or Argo Workflows is not installed)", "campaignNamespaces", r.Namespaces)
		}
		return b.Complete(r)
	}
	opts, err := runCacheOptions(r.Namespaces)
	if err != nil {
		return err
	}
	opts.Scheme, opts.Mapper, opts.HTTPClient = mgr.GetScheme(), mgr.GetRESTMapper(), mgr.GetHTTPClient()
	// Its own cache: the manager's would list Workflows in every namespace,
	// and the chart grants them by a Role in the campaign namespaces only.
	runs, err := cache.New(mgr.GetConfig(), opts)
	if err != nil {
		return err
	}
	if err := mgr.Add(runs); err != nil {
		return err
	}
	wf := &unstructured.Unstructured{}
	wf.SetGroupVersionKind(argo.WorkflowGVK)
	return b.WatchesRawSource(source.Kind[client.Object](runs, wf, handler.EnqueueRequestsFromMapFunc(campaignOfRun), runPhaseChanged)).
		Complete(r)
}

// watchesRuns reports whether the campaigns' Workflows can be watched: there
// are campaign namespaces (a cache without namespaces reads every one) and
// Argo Workflows is installed. Argo installed later is read by the resync
// until the operator restarts.
func (r *RedTeamCampaignReconciler) watchesRuns(mapper meta.RESTMapper) (bool, error) {
	if len(r.Namespaces) == 0 {
		return false, nil
	}
	_, err := mapper.RESTMapping(argo.WorkflowGVK.GroupKind(), argo.WorkflowGVK.Version)
	if meta.IsNoMatchError(err) {
		return false, nil
	}
	return err == nil, err
}

// runCacheOptions caches the Workflows that carry the campaign label in the
// campaign namespaces, each cut to what the watch reads.
func runCacheOptions(namespaces []string) (cache.Options, error) {
	labelled, err := k8slabels.NewRequirement(argo.CampaignLabel, selection.Exists, nil)
	if err != nil {
		return cache.Options{}, err
	}
	nss := make(map[string]cache.Config, len(namespaces))
	for _, n := range namespaces {
		nss[n] = cache.Config{}
	}
	return cache.Options{DefaultNamespaces: nss, DefaultLabelSelector: k8slabels.NewSelector().Add(*labelled), DefaultTransform: trimRun}, nil
}

// trimRun keeps of a Workflow its metadata and phase: the cache only wakes
// the reconciler, which reads Workflows uncached.
func trimRun(o any) (any, error) {
	wf, ok := o.(*unstructured.Unstructured)
	if !ok {
		return o, nil
	}
	wf.SetManagedFields(nil)
	return &unstructured.Unstructured{Object: map[string]any{"apiVersion": wf.GetAPIVersion(), "kind": wf.GetKind(),
		"metadata": wf.Object["metadata"], "status": map[string]any{"phase": runPhase(wf)}}}, nil
}

// campaignOfRun maps a Workflow to the campaign its label names.
func campaignOfRun(_ context.Context, wf client.Object) []reconcile.Request {
	name := wf.GetLabels()[argo.CampaignLabel]
	if name == "" {
		return nil
	}
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: wf.GetNamespace(), Name: name}}}
}

// runPhaseChanged wakes a campaign when one of its runs appears, changes
// phase (it starts or finishes) or is removed, not on each step of a run.
var runPhaseChanged = predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
	return runPhase(e.ObjectOld) != runPhase(e.ObjectNew)
}}

func runPhase(o client.Object) string {
	wf, ok := o.(*unstructured.Unstructured)
	if !ok {
		return ""
	}
	phase, _, _ := unstructured.NestedString(wf.Object, "status", "phase")
	return phase
}
