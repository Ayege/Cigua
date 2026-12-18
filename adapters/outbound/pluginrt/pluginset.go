package pluginrt

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
)

// pluginSet is the connection lifecycle shared by the gRPC plugin runners:
// dial every endpoint, Describe each plugin, keep describing the ones that are
// down in the background until they answer, and close everything on Close.
// R is the runner's ref type; it is filled by the describe callback.
type pluginSet[C any, R any] struct {
	mu      sync.RWMutex
	refs    []R
	clients map[string]C
	conns   []*grpc.ClientConn
	stop    chan struct{}
	// gen counts the answers to Describe: it changes whenever a ref does.
	gen atomic.Uint64
}

// newPluginSet dials specs. placeholder builds the ref listed before Describe
// answers; describe returns the full ref, or false if the plugin is down.
func newPluginSet[C any, R any](ctx context.Context, kind string, specs []PluginSpec,
	newClient func(grpc.ClientConnInterface) C, placeholder func(name string) R,
	describe func(ctx context.Context, name string, c C) (R, bool)) (*pluginSet[C, R], error) {
	s := &pluginSet[C, R]{clients: map[string]C{}, stop: make(chan struct{})}
	var pending []int
	for _, sp := range specs {
		if sp.Endpoint == "" {
			s.Close()
			return nil, fmt.Errorf("%s %s: endpoint required", kind, sp.Name)
		}
		conn, err := Dial(sp)
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("%s %s: %w", kind, sp.Name, err)
		}
		s.conns = append(s.conns, conn)
		s.clients[sp.Name] = newClient(conn)
		s.refs = append(s.refs, placeholder(sp.Name))
		if !s.describeOne(ctx, len(s.refs)-1, sp.Name, describe) {
			pending = append(pending, len(s.refs)-1)
		}
	}
	if len(pending) > 0 {
		// The retry loop outlives the startup context on purpose; Close() stops it.
		go s.retry(context.WithoutCancel(ctx), pending, specs, describe)
	}
	return s, nil
}

func (s *pluginSet[C, R]) describeOne(ctx context.Context, i int, name string, describe func(context.Context, string, C) (R, bool)) bool {
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ref, ok := describe(dctx, name, s.clients[name])
	if !ok {
		return false
	}
	s.mu.Lock()
	s.refs[i] = ref
	s.gen.Add(1)
	s.mu.Unlock()
	return true
}

func (s *pluginSet[C, R]) retry(ctx context.Context, pending []int, specs []PluginSpec, describe func(context.Context, string, C) (R, bool)) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for len(pending) > 0 {
		select {
		case <-s.stop:
			return
		case <-t.C:
		}
		var still []int
		for _, i := range pending {
			if !s.describeOne(ctx, i, specs[i].Name, describe) {
				still = append(still, i)
			}
		}
		pending = still
	}
}

// list returns a copy of the refs.
func (s *pluginSet[C, R]) list() []R {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]R(nil), s.refs...)
}

// client returns the client for a plugin name.
func (s *pluginSet[C, R]) client(name string) (C, bool) {
	c, ok := s.clients[name]
	return c, ok
}

// Close stops the retry loop and closes every connection.
func (s *pluginSet[C, R]) Close() {
	select {
	case <-s.stop:
	default:
		close(s.stop)
	}
	for _, c := range s.conns {
		_ = c.Close()
	}
}
