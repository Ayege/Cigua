package pluginrt

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
)

// How often a plugin is described again (B576). A plugin that has not answered
// yet is asked every describeRetry. One that has is asked again when its
// connection becomes ready after a failure (a restart, a rolled version) and
// every describeRefresh, so a plugin that restarts as another version is not
// believed to be the old one. Whatever the cause, a plugin that has answered
// is asked at most once per describeMinGap, so one that restarts in a loop
// cannot make the guard resolve `detector: auto` again on every request.
var (
	describeRetry   = 5 * time.Second
	describeRefresh = 5 * time.Minute
	describeMinGap  = 30 * time.Second
)

// pluginSet is the connection lifecycle shared by the gRPC plugin runners:
// dial every endpoint, Describe each plugin, keep describing the ones that are
// down in the background until they answer, describe them again when they
// reconnect, and close everything on Close.
// R is the runner's ref type; it is filled by the describe callback.
type pluginSet[C any, R any] struct {
	mu   sync.RWMutex
	kind string
	refs []R
	// at is when each plugin last gave an acceptable answer to Describe, the
	// zero time before the first.
	at      []time.Time
	clients map[string]C
	conns   []*grpc.ClientConn
	stop    chan struct{}
	cancel  context.CancelFunc
	// retry, refresh and minGap are describeRetry, describeRefresh and
	// describeMinGap as they were when the set was made.
	retry, refresh, minGap time.Duration
	// gen counts the answers to Describe that changed a ref: it changes
	// whenever a ref does.
	gen atomic.Uint64
}

// newPluginSet dials specs. placeholder builds the ref listed before Describe
// answers; describe returns the full ref, or false if the plugin is down or
// its answer is not acceptable.
func newPluginSet[C any, R any](ctx context.Context, kind string, specs []PluginSpec,
	newClient func(grpc.ClientConnInterface) C, placeholder func(name string) R,
	describe func(ctx context.Context, name string, c C) (R, bool)) (*pluginSet[C, R], error) {
	s := &pluginSet[C, R]{kind: kind, clients: map[string]C{}, stop: make(chan struct{}),
		retry: describeRetry, refresh: describeRefresh, minGap: describeMinGap}
	// The loops outlive the startup context on purpose; Close() stops them.
	var bg context.Context
	bg, s.cancel = context.WithCancel(context.WithoutCancel(ctx)) //nolint:gosec // Close calls s.cancel
	answered := make([]bool, len(specs))
	for i, sp := range specs {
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
		s.at = append(s.at, time.Time{})
		answered[i] = s.describeOne(ctx, i, sp.Name, describe)
	}
	for i, sp := range specs {
		kick := make(chan struct{}, 1)
		go s.watchConn(bg, s.conns[i], kick)
		go s.maintain(bg, i, sp.Name, answered[i], kick, describe)
	}
	return s, nil
}

// describeOne asks plugin i to describe itself and replaces its ref with the
// answer. It reports whether the plugin gave an acceptable answer; the ref
// and the generation change only when the answer differs from the one held.
func (s *pluginSet[C, R]) describeOne(ctx context.Context, i int, name string, describe func(context.Context, string, C) (R, bool)) bool {
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ref, ok := describe(dctx, name, s.clients[name])
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	first := s.at[i].IsZero()
	s.at[i] = time.Now()
	if reflect.DeepEqual(s.refs[i], ref) {
		return true
	}
	if !first {
		// Say what changed, so ids a new version dropped (coverage that
		// shrank) or added (ids it is now trusted to report) are in the log.
		slog.Warn("plugin described itself again: its answer changed", "kind", s.kind, "plugin", name,
			"was", fmt.Sprintf("%+v", s.refs[i]), "now", fmt.Sprintf("%+v", ref))
	}
	s.refs[i] = ref
	s.gen.Add(1)
	return true
}

// watchConn kicks plugin i's describe loop when its connection becomes ready
// after it was down or idle: the plugin restarted, perhaps as another
// version. It also asks an idle connection to connect, so a plugin that comes
// back is noticed without waiting for a request to reach it.
func (s *pluginSet[C, R]) watchConn(ctx context.Context, conn *grpc.ClientConn, kick chan<- struct{}) {
	state := conn.GetState()
	down := state != connectivity.Ready
	for {
		if state == connectivity.Idle {
			conn.Connect()
		}
		if !conn.WaitForStateChange(ctx, state) {
			return
		}
		state = conn.GetState()
		switch state {
		case connectivity.Ready:
			if down {
				select {
				case kick <- struct{}{}:
				default: // one is waiting already
				}
			}
			down = false
		case connectivity.TransientFailure, connectivity.Idle:
			down = true
		}
	}
}

// maintain describes plugin i again: every describeRetry until it has
// answered, then on a kick from watchConn (at most once per describeMinGap)
// and every describeRefresh.
func (s *pluginSet[C, R]) maintain(ctx context.Context, i int, name string, answered bool, kick <-chan struct{}, describe func(context.Context, string, C) (R, bool)) {
	last := time.Now()
	for {
		wait := s.refresh
		if !answered {
			wait = s.retry
		}
		t := time.NewTimer(wait)
		kicked := false
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-s.stop:
			t.Stop()
			return
		case <-kick:
			kicked = true
		case <-t.C:
		}
		t.Stop()
		if gap := s.minGap - time.Since(last); answered && kicked && gap > 0 {
			g := time.NewTimer(gap) // trailing: the answer is read once the gap has passed
			select {
			case <-ctx.Done():
				g.Stop()
				return
			case <-s.stop:
				g.Stop()
				return
			case <-g.C:
			}
		}
		ok := s.describeOne(ctx, i, name, describe)
		last = time.Now()
		answered = answered || ok
	}
}

// list returns a copy of the refs.
func (s *pluginSet[C, R]) list() []R {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]R(nil), s.refs...)
}

// answers returns each plugin's ref and when it last answered Describe (the
// zero time: never).
func (s *pluginSet[C, R]) answers() ([]R, []time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]R(nil), s.refs...), append([]time.Time(nil), s.at...)
}

// client returns the client for a plugin name.
func (s *pluginSet[C, R]) client(name string) (C, bool) {
	c, ok := s.clients[name]
	return c, ok
}

// Close stops the describe loops and closes every connection.
func (s *pluginSet[C, R]) Close() {
	select {
	case <-s.stop:
	default:
		close(s.stop)
	}
	if s.cancel != nil {
		s.cancel()
	}
	for _, c := range s.conns {
		_ = c.Close()
	}
}
