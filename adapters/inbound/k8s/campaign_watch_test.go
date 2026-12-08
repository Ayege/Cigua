package k8s

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/ayege/cigua/adapters/outbound/argo"
)

// B112: a run that finishes wakes its campaign, so status shows the result
// when the run ends rather than at the next resync.

func TestCampaignWakesWhenItsRunFinishes(t *testing.T) {
	running := scheduledRun("nightly", "1", "1", "Running", "", "")
	progressed := running.DeepCopy()
	progressed.Object["status"].(map[string]any)["nodes"] = map[string]any{"n1": map[string]any{"phase": "Running"}}
	finished := scheduledRun("nightly", "1", "1", "Succeeded", "2026-12-08T02:10:00Z", passingReport)

	want := []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: "ai", Name: "nightly"}}}
	if got := campaignOfRun(context.Background(), finished); !slices.Equal(got, want) {
		t.Errorf("a run wakes the campaign its label names: got %v, want %v", got, want)
	}
	unlabeled := finished.DeepCopy()
	unlabeled.SetLabels(nil)
	if got := campaignOfRun(context.Background(), unlabeled); len(got) != 0 {
		t.Errorf("a Workflow without the campaign label wakes nothing, got %v", got)
	}

	for name, tc := range map[string]struct {
		old, cur *unstructured.Unstructured
		want     bool
	}{
		"finished":            {running, finished, true},
		"progress in a run":   {running, progressed, false},
		"no change":           {finished, finished.DeepCopy(), false},
		"started (scheduled)": {scheduledRun("nightly", "1", "1", "", "", ""), running, true},
	} {
		if got := runPhaseChanged.Update(event.UpdateEvent{ObjectOld: tc.old, ObjectNew: tc.cur}); got != tc.want {
			t.Errorf("%s: wake %v, want %v", name, got, tc.want)
		}
	}
	if !runPhaseChanged.Create(event.CreateEvent{Object: finished}) {
		t.Error("a run seen for the first time (also at start) wakes its campaign")
	}
	if !runPhaseChanged.Delete(event.DeleteEvent{Object: running}) {
		t.Error("a removed run wakes its campaign: a one-shot run gone before its result was read is reported")
	}
}

func TestCampaignRunWatchIsScopedToTheCampaignNamespaces(t *testing.T) {
	opts, err := runCacheOptions([]string{"ai", "eval"})
	if err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(opts.DefaultNamespaces)); !slices.Equal(got, []string{"ai", "eval"}) {
		t.Errorf("the chart grants Workflows by a Role in the campaign namespaces only: cache namespaces %v", got)
	}
	if opts.DefaultLabelSelector == nil ||
		!opts.DefaultLabelSelector.Matches(k8slabels.Set{argo.CampaignLabel: "nightly"}) ||
		opts.DefaultLabelSelector.Matches(k8slabels.Set{"app": "other"}) {
		t.Errorf("only the campaigns' Workflows are cached, selector %v", opts.DefaultLabelSelector)
	}

	// The cache only wakes the reconciler, which reads Workflows uncached:
	// it keeps what campaignOfRun and runPhaseChanged read.
	run := scheduledRun("nightly", "1", "1", "Succeeded", "2026-12-08T02:10:00Z", passingReport)
	run.Object["spec"] = map[string]any{"templates": []any{}}
	run.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: "workflow-controller"}})
	out, err := opts.DefaultTransform(run)
	if err != nil {
		t.Fatal(err)
	}
	kept := out.(*unstructured.Unstructured)
	if kept.GetName() != run.GetName() || kept.GetNamespace() != "ai" || kept.GetLabels()[argo.CampaignLabel] != "nightly" ||
		kept.GroupVersionKind() != argo.WorkflowGVK || runPhase(kept) != "Succeeded" {
		t.Errorf("the cached run lost what the watch reads: %v", kept.Object)
	}
	if _, ok := kept.Object["spec"]; ok || kept.GetManagedFields() != nil {
		t.Errorf("the cached run keeps its spec or managed fields: %v", kept.Object)
	}
	if _, ok, _ := unstructured.NestedMap(kept.Object, "status", "nodes"); ok {
		t.Errorf("the cached run keeps its nodes: %v", kept.Object)
	}
	if other, err := opts.DefaultTransform("tombstone"); err != nil || other != "tombstone" {
		t.Errorf("anything but a Workflow passes unchanged: %v, %v", other, err)
	}
}

func TestCampaignWatchesRunsOnlyWhereItCan(t *testing.T) {
	withArgo := meta.NewDefaultRESTMapper(nil)
	withArgo.Add(argo.WorkflowGVK, meta.RESTScopeNamespace)
	down := errors.New("discovery failed")
	for name, tc := range map[string]struct {
		namespaces []string
		mapper     meta.RESTMapper
		want       bool
		err        error
	}{
		"argo installed":  {[]string{"ai"}, withArgo, true, nil},
		"argo missing":    {[]string{"ai"}, meta.NewDefaultRESTMapper(nil), false, nil},
		"no namespaces":   {nil, withArgo, false, nil},
		"discovery error": {[]string{"ai"}, failingMapper{down}, false, down},
	} {
		r := &RedTeamCampaignReconciler{Namespaces: tc.namespaces}
		got, err := r.watchesRuns(tc.mapper)
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s: watch %v (%v), want %v (%v)", name, got, err, tc.want, tc.err)
		}
	}
}

type failingMapper struct{ err error }

func (f failingMapper) RESTMapping(schema.GroupKind, ...string) (*meta.RESTMapping, error) {
	return nil, f.err
}

func (f failingMapper) KindFor(schema.GroupVersionResource) (schema.GroupVersionKind, error) {
	return schema.GroupVersionKind{}, f.err
}

func (f failingMapper) KindsFor(schema.GroupVersionResource) ([]schema.GroupVersionKind, error) {
	return nil, f.err
}

func (f failingMapper) ResourceFor(schema.GroupVersionResource) (schema.GroupVersionResource, error) {
	return schema.GroupVersionResource{}, f.err
}

func (f failingMapper) ResourcesFor(schema.GroupVersionResource) ([]schema.GroupVersionResource, error) {
	return nil, f.err
}

func (f failingMapper) RESTMappings(schema.GroupKind, ...string) ([]*meta.RESTMapping, error) {
	return nil, f.err
}

func (f failingMapper) ResourceSingularizer(string) (string, error) { return "", f.err }
