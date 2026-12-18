package k8s

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/ayege/cigua/adapters/outbound/argo"
	"github.com/ayege/cigua/api/v1alpha1"
)

const passingReport = `{"risk":5,"passed":true,"attempted":24,"succeeded":1}`

// campaignEnv drives one RedTeamCampaign in namespace "ai" through the
// reconciler against a fake API server.
type campaignEnv struct {
	t   *testing.T
	cl  client.Client
	r   *RedTeamCampaignReconciler
	key types.NamespacedName
}

func oneShotCampaign(name string) *v1alpha1.RedTeamCampaign {
	return &v1alpha1.RedTeamCampaign{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ai", UID: types.UID("uid-" + name), Generation: 1},
		Spec: v1alpha1.RedTeamCampaignSpec{Target: "http://chat.ai.svc/v1", Model: "m"}}
}

func newCampaignEnv(t *testing.T, c *v1alpha1.RedTeamCampaign, build func(*fake.ClientBuilder), objs ...client.Object) *campaignEnv {
	t.Helper()
	b := fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(c).WithObjects(objs...).WithStatusSubresource(c)
	if build != nil {
		build(b)
	}
	cl := b.Build()
	return &campaignEnv{t: t, cl: cl, r: &RedTeamCampaignReconciler{Client: cl, Namespaces: []string{"ai"}}, key: client.ObjectKeyFromObject(c)}
}

func (e *campaignEnv) reconcile() ctrl.Result {
	e.t.Helper()
	res, err := e.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: e.key})
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

func (e *campaignEnv) campaign() *v1alpha1.RedTeamCampaign {
	e.t.Helper()
	var c v1alpha1.RedTeamCampaign
	if err := e.cl.Get(context.Background(), e.key, &c); err != nil {
		e.t.Fatal(err)
	}
	return &c
}

// condition returns the campaign's condition of the given type, or a zero
// condition when it is not set.
func (e *campaignEnv) condition(typ string) metav1.Condition {
	e.t.Helper()
	if c := meta.FindStatusCondition(e.campaign().Status.Conditions, typ); c != nil {
		return *c
	}
	return metav1.Condition{}
}

// edit changes the spec; the fake client does not bump generations.
func (e *campaignEnv) edit(f func(*v1alpha1.RedTeamCampaign)) {
	e.t.Helper()
	c := e.campaign()
	f(c)
	c.Generation++
	if err := e.cl.Update(context.Background(), c); err != nil {
		e.t.Fatal(err)
	}
}

func (e *campaignEnv) argoObject(gvk schema.GroupVersionKind) (*unstructured.Unstructured, bool) {
	e.t.Helper()
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(gvk)
	err := e.cl.Get(context.Background(), types.NamespacedName{Namespace: e.key.Namespace, Name: "cigua-rt-" + e.key.Name}, u)
	return u, err == nil
}

// finish ends the campaign's one-shot Workflow the way Argo records it.
func (e *campaignEnv) finish(phase, at, report string) {
	e.t.Helper()
	wf, ok := e.argoObject(argo.WorkflowGVK)
	if !ok {
		e.t.Fatal("no Workflow to finish")
	}
	wf.Object["status"] = finishedStatus(phase, at, report)
	if err := e.cl.Update(context.Background(), wf); err != nil {
		e.t.Fatal(err)
	}
}

func finishedStatus(phase, at, report string) map[string]any {
	st := map[string]any{"phase": phase, "finishedAt": at}
	if report != "" {
		st["nodes"] = map[string]any{"n1": map[string]any{"outputs": map[string]any{"parameters": []any{
			map[string]any{"name": "report", "value": report}}}}}
	}
	return st
}

// collect removes the one-shot Workflow, as an Argo TTL or a cleanup does.
func (e *campaignEnv) collect() {
	e.t.Helper()
	wf, ok := e.argoObject(argo.WorkflowGVK)
	if !ok {
		e.t.Fatal("no Workflow to collect")
	}
	if err := e.cl.Delete(context.Background(), wf); err != nil {
		e.t.Fatal(err)
	}
}

func TestOneShotCampaignRunsOncePerGeneration(t *testing.T) {
	e := newCampaignEnv(t, oneShotCampaign("once"), nil)
	e.reconcile()
	if _, ok := e.argoObject(argo.WorkflowGVK); !ok {
		t.Fatal("one-shot Workflow not created")
	}
	if got := e.condition("LastRunSucceeded"); got.Status != metav1.ConditionUnknown || got.Reason != "Running" {
		t.Errorf("a started run must be recorded in status, got %+v", got)
	}
	e.finish("Succeeded", "2026-12-01T02:10:00Z", passingReport)
	e.reconcile()
	e.collect()
	for i := 0; i < 3; i++ {
		e.reconcile()
		if _, ok := e.argoObject(argo.WorkflowGVK); ok {
			t.Fatalf("reconcile %d: the campaign ran again at an unchanged generation", i)
		}
	}
	if c := e.campaign(); c.Status.Passed == nil || !*c.Status.Passed {
		t.Fatalf("the finished run's result must stay in status: %+v", c.Status)
	}

	// A spec change is the only thing that runs it again.
	e.edit(func(c *v1alpha1.RedTeamCampaign) { c.Spec.Model = "m2" })
	e.reconcile()
	if wf, ok := e.argoObject(argo.WorkflowGVK); !ok || wf.GetAnnotations()[GenerationAnnotation] != "2" {
		t.Fatalf("a changed spec must run again: %v", wf.GetAnnotations())
	}
}

func TestOneShotCampaignDoesNotRerunWhenItsRunIsLost(t *testing.T) {
	e := newCampaignEnv(t, oneShotCampaign("once"), nil)
	e.reconcile()
	// The Workflow goes away before the reconciler read a result.
	e.collect()
	e.reconcile()
	if _, ok := e.argoObject(argo.WorkflowGVK); ok {
		t.Fatal("the campaign ran again at an unchanged generation")
	}
	got := e.condition("LastRunSucceeded")
	if got.Status != metav1.ConditionFalse || got.Reason != "RunLost" || got.ObservedGeneration != 1 {
		t.Fatalf("a lost run must be reported, got %+v", got)
	}
}

func scheduledCampaign(name string) *v1alpha1.RedTeamCampaign {
	c := oneShotCampaign(name)
	c.Spec.Schedule = "0 2 * * *"
	return c
}

// scheduledRun is a finished Workflow as the campaign's CronWorkflow spawns it.
func scheduledRun(campaign, suffix, generation, phase, at, report string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1", "kind": "Workflow",
		"metadata": map[string]any{"name": "cigua-rt-" + campaign + "-" + suffix, "namespace": "ai",
			"labels":      map[string]any{argo.CampaignLabel: campaign},
			"annotations": map[string]any{GenerationAnnotation: generation}},
		"status": finishedStatus(phase, at, report),
	}}
}

func (e *campaignEnv) create(obj client.Object) {
	e.t.Helper()
	if err := e.cl.Create(context.Background(), obj); err != nil {
		e.t.Fatal(err)
	}
}

// wantNoResult fails when status shows a verdict although no run of the
// current generation produced one.
func (e *campaignEnv) wantNoResult(when string) {
	e.t.Helper()
	c := e.campaign()
	if c.Status.Passed != nil || c.Status.RiskScore != nil || c.Status.Attempted != 0 || c.Status.Succeeded != 0 || c.Status.Errored != 0 {
		e.t.Fatalf("%s: status shows a result that no run of generation %d produced: passed=%v risk=%v attempted=%d",
			when, c.Generation, c.Status.Passed, c.Status.RiskScore, c.Status.Attempted)
	}
	if cond := e.condition("LastRunSucceeded"); cond.Status == metav1.ConditionTrue {
		e.t.Fatalf("%s: condition is True for generation %d: %+v", when, c.Generation, cond)
	}
}

func TestCampaignStatusIsResetWhenTheSpecChanges(t *testing.T) {
	e := newCampaignEnv(t, oneShotCampaign("once"), nil)
	e.reconcile()
	e.finish("Succeeded", "2026-12-01T02:10:00Z", passingReport)
	e.reconcile()
	if got := e.condition("LastRunSucceeded"); got.Status != metav1.ConditionTrue || got.ObservedGeneration != 1 {
		t.Fatalf("generation 1 passed, got %+v", got)
	}

	e.edit(func(c *v1alpha1.RedTeamCampaign) { c.Spec.Target = "http://other.ai.svc/v1" })
	e.reconcile() // the old run is deleted
	e.wantNoResult("while the old run is replaced")
	if got := e.condition("LastRunSucceeded"); got.Status != metav1.ConditionUnknown {
		t.Fatalf("an untested spec must read Unknown, got %+v", got)
	}
	e.reconcile() // the new run is created
	e.wantNoResult("while the new run is in progress")
	if got := e.condition("LastRunSucceeded"); got.Reason != "Running" || got.ObservedGeneration != 2 {
		t.Fatalf("the run of generation 2 is in progress, got %+v", got)
	}

	e.finish("Error", "2026-12-02T02:10:00Z", "")
	e.reconcile()
	e.wantNoResult("after the new run ended in phase Error")
	got := e.condition("LastRunSucceeded")
	if got.Status != metav1.ConditionFalse || got.Reason != "NoReport" || got.ObservedGeneration != 2 {
		t.Fatalf("a run that errored must fail the condition for its generation, got %+v", got)
	}
	if lr := e.campaign().Status.LastRun; lr == nil || lr.UTC().Format("2006-01-02") != "2026-12-02" {
		t.Fatalf("lastRun must be the run of generation 2, got %v", lr)
	}
}

func TestCampaignResultIsAttributedToTheGenerationThatRan(t *testing.T) {
	e := newCampaignEnv(t, oneShotCampaign("once"), nil)
	e.reconcile()
	e.finish("Succeeded", "2026-12-01T02:10:00Z", passingReport)
	e.reconcile()

	// One-shot -> scheduled with another target: the kept run tested generation 1.
	e.edit(func(c *v1alpha1.RedTeamCampaign) {
		c.Spec.Target = "http://other.ai.svc/v1"
		c.Spec.Schedule = "0 2 * * *"
	})
	e.reconcile()
	e.wantNoResult("before the first scheduled run")
	if got := e.condition("LastRunSucceeded"); got.Status != metav1.ConditionUnknown || got.Reason != "Pending" {
		t.Fatalf("an untested spec must read Unknown, got %+v", got)
	}
	cw, _ := e.argoObject(argo.CronWorkflowGVK)
	if gen, _, _ := unstructured.NestedString(cw.Object, "spec", "workflowMetadata", "annotations", GenerationAnnotation); gen != "2" {
		t.Fatalf("scheduled runs must carry the generation they test, got %q", gen)
	}

	// A run rendered from the old spec finishes late: still not a result for generation 2.
	e.create(scheduledRun("once", "late", "1", "Succeeded", "2026-12-03T02:10:00Z", passingReport))
	e.reconcile()
	e.wantNoResult("after a run of generation 1 finished")

	e.create(scheduledRun("once", "new", "2", "Failed", "2026-12-04T02:10:00Z", `{"risk":64,"passed":false,"attempted":24,"succeeded":14}`))
	e.reconcile()
	c := e.campaign()
	got := e.condition("LastRunSucceeded")
	if c.Status.Passed == nil || *c.Status.Passed || *c.Status.RiskScore != 64 || got.Reason != "GateFailed" || got.ObservedGeneration != 2 {
		t.Fatalf("the run of generation 2 must be reported: %+v %+v", c.Status, got)
	}
}

func TestCampaignRunWithoutReportClearsTheEarlierResult(t *testing.T) {
	e := newCampaignEnv(t, scheduledCampaign("nightly"), nil,
		scheduledRun("nightly", "mon", "1", "Succeeded", "2026-12-01T02:10:00Z", passingReport))
	e.reconcile()
	if c := e.campaign(); c.Status.Passed == nil || !*c.Status.Passed {
		t.Fatalf("monday's run passed: %+v", c.Status)
	}
	e.create(scheduledRun("nightly", "tue", "1", "Failed", "2026-12-02T02:10:00Z", ""))
	e.reconcile()
	e.wantNoResult("after a newer run failed without a report")
	if got := e.condition("LastRunSucceeded"); got.Status != metav1.ConditionFalse || got.Reason != "NoReport" {
		t.Fatalf("got %+v", got)
	}
}

// B113: a report that is valid JSON but has no risk score or verdict is no
// report. It must not read as risk 0 and a failed gate, nor enter the history.
func TestCampaignReportWithoutResultIsNoReport(t *testing.T) {
	for _, report := range []string{`{}`, `null`, `{"attempted":24,"succeeded":0}`, `{"risk":5}`, `{"passed":true}`, `[]`, `not json`} {
		t.Run(report, func(t *testing.T) {
			e := newCampaignEnv(t, scheduledCampaign("nightly"), nil,
				scheduledRun("nightly", "mon", "1", "Succeeded", "2026-12-01T02:10:00Z", report))
			e.reconcile()
			e.wantNoResult("after a run whose report holds no result")
			if got := e.condition("LastRunSucceeded"); got.Status != metav1.ConditionFalse || got.Reason != "NoReport" {
				t.Fatalf("got %+v, want False/NoReport", got)
			}
			if runs := e.campaign().Status.RecentRuns; len(runs) != 0 {
				t.Fatalf("a report without a result is not a run: %+v", runs)
			}
		})
	}
}

// foreign returns an Argo object with the name the campaign would use, made
// by someone else.
func foreign(gvk schema.GroupVersionKind, campaign string, spec, status map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"name": "cigua-rt-" + campaign, "namespace": "ai",
			"labels":      map[string]any{argo.CampaignLabel: campaign},
			"annotations": map[string]any{GenerationAnnotation: "1"}},
		"spec": spec,
	}}
	if status != nil {
		u.Object["status"] = status
	}
	u.SetGroupVersionKind(gvk)
	return u
}

func (e *campaignEnv) wantNameConflict(res ctrl.Result) {
	e.t.Helper()
	if got := e.condition("Ready"); got.Status != metav1.ConditionFalse || got.Reason != "NameConflict" {
		e.t.Fatalf("a foreign object must be reported as Ready=False/NameConflict, got %+v", got)
	}
	if res.RequeueAfter < time.Minute {
		e.t.Fatalf("a name conflict needs a person: requeue slowly, got %s", res.RequeueAfter)
	}
}

func TestCampaignLeavesAForeignCronWorkflowAlone(t *testing.T) {
	theirs := foreign(argo.CronWorkflowGVK, "nightly", map[string]any{"schedules": []any{"*/5 * * * *"}}, nil)
	e := newCampaignEnv(t, scheduledCampaign("nightly"), nil, theirs)
	res, err := e.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: e.key})
	if err != nil {
		t.Fatalf("a name conflict is a state to report, not an error to retry: %v", err)
	}
	cw, _ := e.argoObject(argo.CronWorkflowGVK)
	if s, _, _ := unstructured.NestedStringSlice(cw.Object, "spec", "schedules"); len(s) != 1 || s[0] != "*/5 * * * *" {
		t.Fatalf("a CronWorkflow the campaign does not own was overwritten: %v", cw.Object["spec"])
	}
	e.wantNameConflict(res)

	// The conflict is gone: the campaign takes the name and reports ready.
	if err := e.cl.Delete(context.Background(), cw); err != nil {
		t.Fatal(err)
	}
	e.reconcile()
	if cw, ok := e.argoObject(argo.CronWorkflowGVK); !ok || len(cw.GetOwnerReferences()) != 1 {
		t.Fatal("CronWorkflow not created once the name was free")
	}
	if got := e.condition("Ready"); got.Status != metav1.ConditionTrue {
		t.Fatalf("got %+v", got)
	}
}

func TestCampaignLeavesAForeignWorkflowAlone(t *testing.T) {
	for name, generation := range map[string]string{"same generation": "1", "other generation": "7"} {
		t.Run(name, func(t *testing.T) {
			theirs := foreign(argo.WorkflowGVK, "once", map[string]any{"entrypoint": "theirs"},
				finishedStatus("Succeeded", "2026-12-01T02:10:00Z", passingReport))
			theirs.SetAnnotations(map[string]string{GenerationAnnotation: generation})
			e := newCampaignEnv(t, oneShotCampaign("once"), nil, theirs)
			res, err := e.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: e.key})
			if err != nil {
				t.Fatalf("a name conflict is a state to report, not an error to retry: %v", err)
			}
			wf, ok := e.argoObject(argo.WorkflowGVK)
			if !ok || wf.GetAnnotations()[GenerationAnnotation] != generation {
				t.Fatalf("a Workflow the campaign does not own was changed or deleted: %v", wf.Object)
			}
			e.wantNameConflict(res)
			e.wantNoResult("with only a foreign Workflow")
		})
	}
}

// versions returns the resourceVersions of the campaign and its Argo object:
// every write to either changes one of them.
func (e *campaignEnv) versions(gvk schema.GroupVersionKind) [2]string {
	e.t.Helper()
	obj, ok := e.argoObject(gvk)
	if !ok {
		e.t.Fatalf("no %s", gvk.Kind)
	}
	return [2]string{e.campaign().ResourceVersion, obj.GetResourceVersion()}
}

func TestCampaignReconcileWritesOnlyWhenSomethingChanged(t *testing.T) {
	for name, tc := range map[string]struct {
		campaign *v1alpha1.RedTeamCampaign
		gvk      schema.GroupVersionKind
	}{
		"scheduled": {scheduledCampaign("nightly"), argo.CronWorkflowGVK},
		"one-shot":  {oneShotCampaign("nightly"), argo.WorkflowGVK},
	} {
		t.Run(name, func(t *testing.T) {
			e := newCampaignEnv(t, tc.campaign, nil,
				scheduledRun("nightly", "mon", "1", "Succeeded", "2026-12-01T02:10:00Z", passingReport))
			e.reconcile()
			settled := e.versions(tc.gvk)
			for i := 0; i < 3; i++ {
				e.reconcile()
			}
			if got := e.versions(tc.gvk); got != settled {
				t.Fatalf("reconciling an unchanged campaign wrote to the API: campaign and %s at %v, were %v", tc.gvk.Kind, got, settled)
			}
		})
	}
}

func TestCampaignCronWorkflowFollowsTheSpecAndRevertsDrift(t *testing.T) {
	e := newCampaignEnv(t, scheduledCampaign("nightly"), nil)
	e.reconcile()
	schedules := func() []string {
		cw, _ := e.argoObject(argo.CronWorkflowGVK)
		s, _, _ := unstructured.NestedStringSlice(cw.Object, "spec", "schedules")
		return s
	}

	e.edit(func(c *v1alpha1.RedTeamCampaign) { c.Spec.Schedule = "0 4 * * *" })
	e.reconcile()
	if got := schedules(); len(got) != 1 || got[0] != "0 4 * * *" {
		t.Fatalf("CronWorkflow did not follow the spec: %v", got)
	}

	cw, _ := e.argoObject(argo.CronWorkflowGVK)
	if err := unstructured.SetNestedStringSlice(cw.Object, []string{"* * * * *"}, "spec", "schedules"); err != nil {
		t.Fatal(err)
	}
	if err := e.cl.Update(context.Background(), cw); err != nil {
		t.Fatal(err)
	}
	e.reconcile()
	if got := schedules(); len(got) != 1 || got[0] != "0 4 * * *" {
		t.Fatalf("a hand-edited CronWorkflow was not brought back to the spec: %v", got)
	}
}

// countDeletes counts the Delete calls the reconciler makes.
func countDeletes(n *int) func(*fake.ClientBuilder) {
	return func(b *fake.ClientBuilder) {
		b.WithInterceptorFuncs(interceptor.Funcs{Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			*n++
			return cl.Delete(ctx, obj, opts...)
		}})
	}
}

func TestCampaignDeletesAStaleWorkflowOnce(t *testing.T) {
	deletes := 0
	e := newCampaignEnv(t, oneShotCampaign("once"), countDeletes(&deletes))
	e.reconcile()
	wf, _ := e.argoObject(argo.WorkflowGVK)
	wf.SetFinalizers([]string{"workflows.argoproj.io/artifact-gc"})
	if err := e.cl.Update(context.Background(), wf); err != nil {
		t.Fatal(err)
	}

	e.edit(func(c *v1alpha1.RedTeamCampaign) { c.Spec.Model = "m2" })
	if res := e.reconcile(); deletes != 1 || res.RequeueAfter == 0 || res.RequeueAfter > time.Minute {
		t.Fatalf("the stale Workflow must be deleted and checked again soon: %d deletes, requeue %s", deletes, res.RequeueAfter)
	}
	for i := 0; i < 3; i++ {
		e.reconcile()
	}
	if deletes != 1 {
		t.Fatalf("a Workflow held by a finalizer was deleted %d times", deletes)
	}

	// The finalizer is released: the campaign runs for the new generation.
	wf, _ = e.argoObject(argo.WorkflowGVK)
	wf.SetFinalizers(nil)
	if err := e.cl.Update(context.Background(), wf); err != nil {
		t.Fatal(err)
	}
	e.reconcile()
	if wf, ok := e.argoObject(argo.WorkflowGVK); !ok || wf.GetAnnotations()[GenerationAnnotation] != "2" {
		t.Fatalf("no run for generation 2 after the old Workflow was gone: %v", wf.GetAnnotations())
	}
}

func TestCampaignBacksOffWhileAStaleWorkflowIsHeld(t *testing.T) {
	c := oneShotCampaign("once")
	c.Generation = 2
	held := &unstructured.Unstructured{Object: argo.Workflow(c)}
	held.SetGroupVersionKind(argo.WorkflowGVK)
	held.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "RedTeamCampaign",
		Name: c.Name, UID: c.UID, Controller: ptr(true)}})
	held.SetAnnotations(map[string]string{GenerationAnnotation: "1"})
	held.SetFinalizers([]string{"workflows.argoproj.io/artifact-gc"})
	since := metav1.NewTime(time.Now().Add(-time.Hour))
	held.SetDeletionTimestamp(&since)

	deletes := 0
	e := newCampaignEnv(t, c, countDeletes(&deletes), held)
	if res := e.reconcile(); deletes != 0 || res.RequeueAfter < time.Minute {
		t.Fatalf("a Workflow in deletion for an hour: %d more deletes, requeue %s", deletes, res.RequeueAfter)
	}
}

func TestCampaignInDeletionStartsNothing(t *testing.T) {
	for name, c := range map[string]*v1alpha1.RedTeamCampaign{"one-shot": oneShotCampaign("going"), "scheduled": scheduledCampaign("going")} {
		t.Run(name, func(t *testing.T) {
			now := metav1.Now()
			c.DeletionTimestamp, c.Finalizers = &now, []string{"example.com/hold"}
			e := newCampaignEnv(t, c, nil)
			e.reconcile()
			for _, gvk := range []schema.GroupVersionKind{argo.WorkflowGVK, argo.CronWorkflowGVK} {
				if _, ok := e.argoObject(gvk); ok {
					t.Fatalf("a campaign that is being deleted created a %s", gvk.Kind)
				}
			}
		})
	}
}

// Without the Argo CRDs, or after they were removed while the operator ran
// (the RESTMapper still maps the kinds and the API server answers NotFound,
// B385), a campaign reports ArgoNotInstalled and is retried slowly.
func TestCampaignReportsThatArgoIsNotInstalled(t *testing.T) {
	// A run started before Argo went: its Workflow is gone (RunLost), and
	// listing the runs finds no resource.
	started := func(name string) *v1alpha1.RedTeamCampaign {
		c := oneShotCampaign(name)
		c.Status.Conditions = []metav1.Condition{{Type: "LastRunSucceeded", Status: metav1.ConditionUnknown, Reason: "Running",
			ObservedGeneration: 1, LastTransitionTime: metav1.Now()}}
		return c
	}
	for _, tc := range []struct {
		name    string
		c       func(string) *v1alpha1.RedTeamCampaign
		answer  func(schema.GroupVersionKind) error
		lastRun string
	}{
		{"one-shot, not installed", oneShotCampaign, noMatch, "Pending"},
		{"scheduled, not installed", scheduledCampaign, noMatch, "Pending"},
		{"one-shot, removed after start", oneShotCampaign, removed, "Pending"},
		{"scheduled, removed after start", scheduledCampaign, removed, "Pending"},
		{"one-shot run started, removed after start", started, removed, "RunLost"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newCampaignEnv(t, tc.c("early"), notServed(argo.WorkflowGVK.Group, tc.answer))
			res, err := e.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: e.key})
			if err != nil {
				t.Fatalf("missing CRDs are a state to report, not an error to retry: %v", err)
			}
			if got := e.condition("Ready"); got.Status != metav1.ConditionFalse || got.Reason != "ArgoNotInstalled" {
				t.Fatalf("want Ready=False/ArgoNotInstalled, got %+v", got)
			}
			if res.RequeueAfter < time.Minute {
				t.Fatalf("requeue slowly until Argo is installed, got %s", res.RequeueAfter)
			}
			e.wantNoResult("without Argo")
			if got := e.condition("LastRunSucceeded"); got.Reason != tc.lastRun {
				t.Fatalf("want last run %s, got %+v", tc.lastRun, got)
			}
		})
	}
}

// ADR-0051 (B221, B222): a campaign runs only in the campaign namespaces and
// only with the default image or an image on the operator's list, by digest.

const (
	chartRepo   = "ghcr.io/ayege/cigua"
	digestA     = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB     = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	defaultTest = chartRepo + "@" + digestB
)

// scopedEnv is a campaign env whose operator allows the chart repository and
// runs campaigns in "ai" only, with events recorded.
func scopedEnv(t *testing.T, c *v1alpha1.RedTeamCampaign, build func(*fake.ClientBuilder), objs ...client.Object) (*campaignEnv, *eventLog) {
	t.Helper()
	e := newCampaignEnv(t, c, build, objs...)
	ev := &eventLog{}
	e.r.Images, e.r.DefaultImage, e.r.Recorder = argo.Images{chartRepo}, defaultTest, ev
	return e, ev
}

// wantRefused checks Ready=False with reason, one Warning InvalidConfig
// event saying want, and no Argo object.
func (e *campaignEnv) wantRefused(ev *eventLog, reason, want string) {
	e.t.Helper()
	if got := e.condition("Ready"); got.Status != metav1.ConditionFalse || got.Reason != reason || !strings.Contains(got.Message, want) {
		e.t.Fatalf("want Ready=False/%s saying %q, got %+v", reason, want, got)
	}
	es := ev.about(e.key.Name)
	if len(es) != 1 || !strings.Contains(es[0], "Warning InvalidConfig") || !strings.Contains(es[0], want) {
		e.t.Fatalf("want one Warning InvalidConfig event saying %q, got %v", want, es)
	}
	for _, gvk := range []schema.GroupVersionKind{argo.WorkflowGVK, argo.CronWorkflowGVK} {
		if _, ok := e.argoObject(gvk); ok {
			e.t.Fatalf("a refused campaign has a %s", gvk.Kind)
		}
	}
}

func TestCampaignRefusesAnImageWithoutDigest(t *testing.T) {
	// The CRD refuses this form too; an operator over older CRDs (Helm
	// never upgrades crds/) still must not run it.
	for _, img := range []string{chartRepo, chartRepo + ":0.5.0", chartRepo + "@sha256:abc", chartRepo + "@" + strings.ToUpper(digestA)} {
		t.Run(img, func(t *testing.T) {
			c := oneShotCampaign("tagged")
			c.Spec.Image = img
			e, ev := scopedEnv(t, c, nil)
			e.reconcile()
			e.wantRefused(ev, "ImageNotAllowed", "not pinned by digest")
			e.reconcile() // the same refusal is not reported twice
			if es := ev.about("tagged"); len(es) != 1 {
				t.Fatalf("a repeated refusal must not add events: %v", es)
			}
		})
	}
}

func TestCampaignRefusesAnImageOffTheList(t *testing.T) {
	c := scheduledCampaign("other")
	c.Spec.Image = "registry.example/tools/shell@" + digestA
	// A schedule rendered before the check (an upgrade) is stopped.
	prior := &unstructured.Unstructured{}
	prior.SetGroupVersionKind(argo.CronWorkflowGVK)
	prior.SetNamespace("ai")
	prior.SetName("cigua-rt-other")
	prior.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "RedTeamCampaign",
		Name: c.Name, UID: c.UID, Controller: ptr(true)}})
	e, ev := scopedEnv(t, c, nil, prior)
	e.reconcile()
	e.wantRefused(ev, "ImageNotAllowed", "not on the operator's campaign image list")

	// A pinned entry allows that digest only.
	c2 := oneShotCampaign("pinned")
	c2.Spec.Image = chartRepo + "@" + digestA
	e2, ev2 := scopedEnv(t, c2, nil)
	e2.r.Images = argo.Images{chartRepo + "@" + digestB}
	e2.reconcile()
	e2.wantRefused(ev2, "ImageNotAllowed", "not on the operator's campaign image list")
}

// B464: the CRD refuses a target spec that cannot run, and Helm never
// upgrades crds/, so the operator refuses it too.
func TestCampaignRefusesATargetThatCannotRun(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*v1alpha1.RedTeamCampaignSpec)
		want string
	}{
		"no target":                {func(s *v1alpha1.RedTeamCampaignSpec) { s.Target = "" }, "exactly one of target and targetPlugin"},
		"two targets":              {func(s *v1alpha1.RedTeamCampaignSpec) { s.TargetPlugin, s.JudgePluginsConfigMap = "agent", "plugins" }, "exactly one of target and targetPlugin"},
		"plugin without file":      {func(s *v1alpha1.RedTeamCampaignSpec) { s.Target, s.TargetPlugin = "", "agent" }, "set judgePluginsConfigMap"},
		"certificate without file": {func(s *v1alpha1.RedTeamCampaignSpec) { s.PluginTLSSecret = "client" }, "set judgePluginsConfigMap"},
		"bedrock, no secret":       {func(s *v1alpha1.RedTeamCampaignSpec) { s.API = "bedrock" }, "set awsCredentialsSecret"},
		"http, no body":            {func(s *v1alpha1.RedTeamCampaignSpec) { s.API = "http" }, "set bodyTemplate"},
		"secret on openai":         {func(s *v1alpha1.RedTeamCampaignSpec) { s.AWSCredentialsSecret = "aws" }, "apply to api bedrock only"},
		"template on openai":       {func(s *v1alpha1.RedTeamCampaignSpec) { s.BodyTemplate = "{}" }, "apply to api http only"},
		"response on a plugin": {func(s *v1alpha1.RedTeamCampaignSpec) {
			s.Target, s.TargetPlugin, s.JudgePluginsConfigMap, s.ResponsePath = "", "agent", "p", "a.b"
		}, "apply to api http only"},
	} {
		t.Run(name, func(t *testing.T) {
			c := oneShotCampaign("invalid")
			tc.edit(&c.Spec)
			e, ev := scopedEnv(t, c, nil)
			e.reconcile()
			e.wantRefused(ev, "InvalidSpec", tc.want)
		})
	}
}

func TestCampaignRefusesANamespaceOffTheList(t *testing.T) {
	// The operator has no rights on Workflows outside the campaign
	// namespaces: any Argo call there fails, as RBAC would.
	forbidden := func(b *fake.ClientBuilder) {
		deny := func(obj any) error {
			if _, ok := obj.(*unstructured.Unstructured); ok {
				return fmt.Errorf("forbidden: workflows in namespace ai")
			}
			return nil
		}
		b.WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if err := deny(obj); err != nil {
					return err
				}
				return cl.Get(ctx, key, obj, opts...)
			},
			Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if err := deny(obj); err != nil {
					return err
				}
				return cl.Create(ctx, obj, opts...)
			},
			Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if err := deny(obj); err != nil {
					return err
				}
				return cl.Delete(ctx, obj, opts...)
			},
		})
	}
	for name, c := range map[string]*v1alpha1.RedTeamCampaign{"default image": oneShotCampaign("elsewhere"), "scheduled": scheduledCampaign("elsewhere")} {
		t.Run(name, func(t *testing.T) {
			e, ev := scopedEnv(t, c, forbidden)
			e.r.Namespaces = []string{"cigua-system", "red-team"}
			if _, err := e.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: e.key}); err != nil {
				t.Fatalf("a refusal is reported in status, not retried: %v", err)
			}
			if got := e.condition("Ready"); got.Status != metav1.ConditionFalse || got.Reason != "NamespaceNotAllowed" || !strings.Contains(got.Message, `"ai"`) {
				t.Fatalf("want Ready=False/NamespaceNotAllowed, got %+v", got)
			}
			if es := ev.about("elsewhere"); len(es) != 1 || !strings.Contains(es[0], "Warning InvalidConfig") || !strings.Contains(es[0], "campaign namespaces") {
				t.Fatalf("want one Warning InvalidConfig event, got %v", es)
			}
		})
	}
	// No namespace configured: nothing runs.
	e, ev := scopedEnv(t, oneShotCampaign("none"), nil)
	e.r.Namespaces = nil
	e.reconcile()
	e.wantRefused(ev, "NamespaceNotAllowed", "campaign namespaces")
}

func TestCampaignAllowedImagesRunWithoutAToken(t *testing.T) {
	for name, tc := range map[string]struct{ image, entry, want string }{
		"default image":       {"", chartRepo, defaultTest},
		"listed repository":   {chartRepo + "@" + digestA, chartRepo, chartRepo + "@" + digestA},
		"tag and digest":      {chartRepo + ":0.5.0@" + digestA, chartRepo, chartRepo + ":0.5.0@" + digestA},
		"listed digest":       {chartRepo + "@" + digestA, chartRepo + "@" + digestA, chartRepo + "@" + digestA},
		"registry with port":  {"localhost:5000/cigua@" + digestA, "localhost:5000/cigua", "localhost:5000/cigua@" + digestA},
		"empty list, default": {"", "", defaultTest},
	} {
		t.Run(name, func(t *testing.T) {
			c := oneShotCampaign("ok")
			c.Spec.Image = tc.image
			e, ev := scopedEnv(t, c, nil)
			e.r.Images = nil
			if tc.entry != "" {
				e.r.Images = argo.Images{tc.entry}
			}
			e.reconcile()
			wf, ok := e.argoObject(argo.WorkflowGVK)
			if !ok {
				t.Fatalf("allowed campaign not run: %+v, events %v", e.condition("Ready"), ev.about("ok"))
			}
			spec := wf.Object["spec"].(map[string]any)
			tmpl := spec["templates"].([]any)[0].(map[string]any)
			if got := tmpl["container"].(map[string]any)["image"]; got != tc.want {
				t.Errorf("image %v, want %s", got, tc.want)
			}
			if spec["automountServiceAccountToken"] != false || spec["serviceAccountName"] != argo.ServiceAccount {
				t.Errorf("the campaign pod must run as %s without a token: %v", argo.ServiceAccount, spec)
			}
			if ex, _ := spec["executor"].(map[string]any); ex["serviceAccountName"] != argo.ExecutorServiceAccount {
				t.Errorf("Argo needs the executor service account when the token is off: %v", spec["executor"])
			}
			if got := e.condition("Ready"); got.Status != metav1.ConditionTrue {
				t.Errorf("Ready: %+v", got)
			}
			if es := ev.about("ok"); len(es) != 0 {
				t.Errorf("an allowed campaign gets no events: %v", es)
			}
		})
	}
}
