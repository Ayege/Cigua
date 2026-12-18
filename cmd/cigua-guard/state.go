package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/cluster"

	"github.com/ayege/cigua/adapters/outbound/kubestate"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/internal/wiring"
)

// sharedState builds the state backend (ADR-0027). "kubernetes" keeps
// approvals, runtime grants and runtime quarantines in cigua.dev resources:
// a namespace-scoped watch cache serves the hot path, compare-and-swap reads
// go straight to the API server. The store is returned for collect.
func sharedState(ctx context.Context, backend, namespace string) (*wiring.SharedState, *kubestate.Store, error) {
	switch backend {
	case "", "memory":
		return nil, nil, nil
	case "kubernetes":
	default:
		return nil, nil, fmt.Errorf("unknown --state %q (memory | kubernetes)", backend)
	}
	if namespace == "" {
		return nil, nil, errors.New("--state=kubernetes needs --state-namespace or POD_NAMESPACE")
	}
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return nil, nil, err
	}
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		return nil, nil, err
	}
	// The policy rollback marks are a ConfigMap (B480); the plugin status
	// ConfigMap is patched, never read through the cache (B575).
	if err := corev1.AddToScheme(s); err != nil {
		return nil, nil, err
	}
	cl, err := cluster.New(cfg, func(o *cluster.Options) {
		o.Scheme = s
		o.Cache = cache.Options{DefaultNamespaces: map[string]cache.Config{namespace: {}}}
	})
	if err != nil {
		return nil, nil, err
	}
	go func() { _ = cl.Start(ctx) }()
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !cl.GetCache().WaitForCacheSync(sctx) {
		return nil, nil, errors.New("shared state: cache did not sync")
	}
	st := &kubestate.Store{Client: cl.GetClient(), Direct: cl.GetAPIReader(), Namespace: namespace}
	// Approvals an older guard wrote get the agent label, so the per-agent
	// cap counts them (B350). A failure leaves them uncounted until they
	// expire; it does not stop the guard.
	if n, err := st.LabelApprovals(sctx); err != nil {
		slog.Warn("ToolApprovals written before the agent label could not be labelled; they do not count toward the per-agent cap until they expire", "err", err)
	} else if n > 0 {
		slog.Info("labelled the ToolApprovals written before the agent label", "count", n)
	}
	return &wiring.SharedState{Approvals: st, Quarantines: st.QuarantineStore(), Grants: st.GrantStore(), PolicyMarks: st.PolicyMarkStore(), Namespace: namespace}, st, nil
}

// collect removes grant objects that can never matter again every 10
// minutes (one hour of grace), so AgentGrant and GrantUsage objects don't
// accumulate: expired grants, and counters that no grant in effect reads
// (policyGrants are the AgentPolicy grants this replica loaded, B237).
// ToolApprovals are pruned by the approval use case after its retention
// (kubestate.Prune, B86).
func collect(ctx context.Context, st *kubestate.Store, policyGrants func() map[string]string) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			cctx, cancel := context.WithTimeout(ctx, time.Minute)
			_, _ = st.Collect(cctx, now, time.Hour, policyGrants())
			cancel()
		}
	}
}
