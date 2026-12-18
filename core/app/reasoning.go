package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// ReasoningBindings binds encrypted reasoning items to the agent identity,
// session and model whose reply carried them, and finds the items a request
// carries that were not issued there (B208, ADR-0049). Providers return
// hidden reasoning as an encrypted value the client sends back; research
// shows such values can be swapped between sessions, users and models of one
// provider, so a weaker model decrypts and prints a stronger one's
// reasoning (arXiv 2608.09867, 2026-08-10). The provider is where the
// binding belongs; the guard is the only place a deployment can add it.
// The state is behind ports.ReasoningItemStore (ADR-0040).
type ReasoningBindings struct {
	Store ports.ReasoningItemStore
	Clock ports.Clock
	// Key keys the item hashes (HMAC-SHA256). The memory store's is drawn
	// when the guard starts, so the hashes mean nothing outside the process.
	// A shared store keys every hash with the deployment's key itself
	// (ADR-0041), so the core then hashes with none: empty uses a fixed
	// prefix.
	Key []byte
	// TTL is how long an issued item is known after its last use (default
	// DefaultReasoningTTL).
	TTL time.Duration
	// MaxItems bounds the store (default DefaultReasoningMaxItems item
	// hashes); MaxPerKey one (agent, session, model) (default
	// DefaultReasoningMaxPerKey); MaxPerAgent one agent identity over all its
	// sessions and models (default DefaultReasoningMaxPerAgent, B534). A full
	// store records no new item and never evicts a live one.
	MaxItems, MaxPerKey, MaxPerAgent int
	// OnError is called with "record" or "known" when the store fails.
	OnError func(op string)
}

// Reasoning binding defaults (cigua-guard -reasoning-ttl,
// -reasoning-max-items and -reasoning-max-per-agent; the per-key bound has
// no flag). A shared store sizes its bucket and its counted index by them.
const (
	DefaultReasoningTTL       = 24 * time.Hour
	DefaultReasoningMaxItems  = 200000
	DefaultReasoningMaxPerKey = 4096
	// DefaultReasoningMaxPerAgent is a tenth of the store: ten agent
	// identities, not one, fill it (T262).
	DefaultReasoningMaxPerAgent = 20000
)

// Reasoning binding errors.
var (
	ErrReasoningStore   = errors.New("the reasoning item store failed")
	ErrReasoningFull    = errors.New("the reasoning item store is full of live items")
	ErrReasoningKeyFull = errors.New("this agent, session and model, or this agent over all its sessions, hold too many live reasoning items")
)

func (uc *ReasoningBindings) failed(op string, err error) error {
	return storeErrors{Full: ErrReasoningFull, Limit: ErrReasoningKeyFull, Failed: ErrReasoningStore}.wrap(err, op, uc.OnError)
}

func (uc *ReasoningBindings) limits() ports.ReasoningItemLimits {
	return ports.ReasoningItemLimits{Max: positive(uc.MaxItems, DefaultReasoningMaxItems), PerKey: positive(uc.MaxPerKey, DefaultReasoningMaxPerKey),
		PerAgent: positive(uc.MaxPerAgent, DefaultReasoningMaxPerAgent)}
}

func (uc *ReasoningBindings) ttl() time.Duration { return positive(uc.TTL, DefaultReasoningTTL) }

// hash is the keyed hash of one item: its kind and its exact value.
func (uc *ReasoningBindings) hash(it domain.ReasoningItem) domain.ValueHash {
	m := hmac.New(sha256.New, append([]byte("cigua-reasoning\x00"), uc.Key...))
	m.Write([]byte(it.Kind))
	m.Write([]byte{0})
	m.Write([]byte(it.Value))
	var out domain.ValueHash
	copy(out[:], m.Sum(nil))
	return out
}

func (uc *ReasoningBindings) hashes(items []domain.ReasoningItem) []domain.ValueHash {
	out := make([]domain.ValueHash, len(items))
	for i, it := range items {
		out[i] = uc.hash(it)
	}
	return out
}

// Issue records the items a reply carried as issued to (agent, session,
// model). An error names a store failure or a full store: the items it
// could not record will look replayed when a request carries them.
func (uc *ReasoningBindings) Issue(ctx context.Context, agent, session, model string, items []domain.ReasoningItem) error {
	if uc == nil || uc.Store == nil || len(items) == 0 {
		return nil
	}
	key := domain.ReasoningKey{Agent: agent, Session: session, Model: model}
	if err := uc.Store.Record(ctx, key, uc.hashes(items), uc.Clock.Now(), uc.ttl(), uc.limits()); err != nil {
		return uc.failed("record", err)
	}
	return nil
}

// Check returns, in order, the items a request carries that were not issued
// to (agent, session, model), and renews the ones that were. An error means
// the check could not be made.
func (uc *ReasoningBindings) Check(ctx context.Context, agent, session, model string, items []domain.ReasoningItem) ([]domain.ReasoningItem, error) {
	if uc == nil || uc.Store == nil || len(items) == 0 {
		return nil, nil
	}
	key := domain.ReasoningKey{Agent: agent, Session: session, Model: model}
	hs := uc.hashes(items)
	now := uc.Clock.Now()
	known, err := uc.Store.Known(ctx, key, hs, now)
	if err != nil {
		return nil, uc.failed("known", err)
	}
	var unknown []domain.ReasoningItem
	var renew []domain.ValueHash
	for i, it := range items {
		if i < len(known) && known[i] {
			renew = append(renew, hs[i])
		} else {
			unknown = append(unknown, it)
		}
	}
	if len(renew) > 0 {
		// A renewal adds nothing new, so it cannot fill the store; a failure
		// only shortens the items' life.
		if err := uc.Store.Record(ctx, key, renew, now, uc.ttl(), uc.limits()); err != nil {
			_ = uc.failed("record", err)
		}
	}
	return unknown, nil
}
