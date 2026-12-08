package main

import (
	"context"
	"errors"
	"fmt"
	"time"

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
// go straight to the API server.
func sharedState(ctx context.Context, backend, namespace string) (*wiring.SharedState, error) {
	switch backend {
	case "", "memory":
		return nil, nil
	case "kubernetes":
	default:
		return nil, fmt.Errorf("unknown --state %q (memory | kubernetes)", backend)
	}
	if namespace == "" {
		return nil, errors.New("--state=kubernetes needs --state-namespace or POD_NAMESPACE")
	}
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return nil, err
	}
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		return nil, err
	}
	cl, err := cluster.New(cfg, func(o *cluster.Options) {
		o.Scheme = s
		o.Cache = cache.Options{DefaultNamespaces: map[string]cache.Config{namespace: {}}}
	})
	if err != nil {
		return nil, err
	}
	go func() { _ = cl.Start(ctx) }()
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !cl.GetCache().WaitForCacheSync(sctx) {
		return nil, errors.New("shared state: cache did not sync")
	}
	st := &kubestate.Store{Client: cl.GetClient(), Direct: cl.GetAPIReader(), Namespace: namespace}
	go collect(ctx, st)
	return &wiring.SharedState{Approvals: st, Quarantines: st.QuarantineStore(), Grants: st.GrantStore()}, nil
}

// collect removes expired grant objects every 10 minutes (one hour of grace),
// so AgentGrant and GrantUsage objects don't accumulate. ToolApprovals are
// pruned by the approval use case after its retention (kubestate.Prune, B86).
func collect(ctx context.Context, st *kubestate.Store) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			cctx, cancel := context.WithTimeout(ctx, time.Minute)
			_, _ = st.Collect(cctx, now, time.Hour)
			cancel()
		}
	}
}
