package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ayege/cigua/adapters/outbound/flowstore/jetstream"
	"github.com/ayege/cigua/internal/wiring"
)

// flowStoreOptions are the -flow-store flags, with the flow, plan, A2A
// binding and reasoning item bounds the buckets are sized by. A2ATTL is zero
// when A2A binding is off, ReasoningTTL when reasoning binding is off.
type flowStoreOptions struct {
	Backend, URL, Bucket, CredsDir, KeysDir                             string
	Replicas                                                            int
	MaxBytes                                                            int64
	MaxSessions, MaxValues, MaxPlans, MaxA2ABindings, MaxReasoningItems int
	SessionMaxPerAgent                                                  int
	PlanTTL, A2ATTL, ReasoningTTL                                       time.Duration
}

// flowStores builds the flow-state backend (ADR-0040, ADR-0041). "memory"
// keeps flow state, plans, A2A bindings, reasoning items and session
// features, and the rate limit of response playbooks, in this replica (nil
// stores); "jetstream" shares them through
// NATS JetStream key-value buckets. close releases the connection.
func flowStores(ctx context.Context, o flowStoreOptions) (stores *wiring.FlowStores, closeFn func(), err error) {
	switch o.Backend {
	case "", "memory":
		return nil, func() {}, nil
	case "jetstream":
	default:
		return nil, nil, fmt.Errorf("unknown -flow-store %q (memory | jetstream)", o.Backend)
	}
	if o.URL == "" || o.KeysDir == "" {
		return nil, nil, errors.New("-flow-store=jetstream needs -flow-store-url and -flow-store-keys")
	}
	keys, err := jetstream.LoadKeys(o.KeysDir)
	if err != nil {
		return nil, nil, err
	}
	cfg := jetstream.Config{URL: o.URL, Bucket: o.Bucket, Replicas: o.Replicas, Keys: keys,
		LabelTTL: wiring.FlowTTL, PlanTTL: o.PlanTTL, MaxBytes: o.MaxBytes,
		MaxSessions: o.MaxSessions, MaxValues: o.MaxValues, MaxPlans: o.MaxPlans,
		A2ATTL: o.A2ATTL, MaxA2ABindings: o.MaxA2ABindings,
		ReasoningTTL: o.ReasoningTTL, MaxReasoningItems: o.MaxReasoningItems, SessionMaxPerAgent: o.SessionMaxPerAgent}
	if o.CredsDir != "" {
		cfg.CredsFile = existing(filepath.Join(o.CredsDir, "nats.creds"))
		cfg.CAFile = existing(filepath.Join(o.CredsDir, "ca.crt"))
	}
	s, err := jetstream.Open(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	fs := &wiring.FlowStores{Provenance: s.Provenance, Plans: s.Plans, Sessions: s.Sessions, Seen: s.Seen, Playbooks: s.Playbooks, PolicyMarks: s.Policy}
	// A nil pointer is not a nil interface.
	if s.A2A != nil {
		fs.A2A = s.A2A
	}
	if s.Reasoning != nil {
		fs.Reasoning = s.Reasoning
	}
	return fs, s.Close, nil
}

// existing returns path when the file exists, else "".
func existing(path string) string {
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}
