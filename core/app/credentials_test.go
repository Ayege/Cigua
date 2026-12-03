package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// mintClock is a settable clock.
type mintClock struct{ t time.Time }

func (c *mintClock) Now() time.Time { return c.t }

func mintAllowAll(context.Context, ports.MintRequest) error { return nil }

func newMinter(t *testing.T) (*MintCredential, *fakes.Broker, *fakes.Auditor, *mintClock) {
	t.Helper()
	clk := &mintClock{t: time.Unix(1_000_000, 0)}
	b := &fakes.Broker{Clock: clk, TTL: time.Hour}
	aud := &fakes.Auditor{}
	return &MintCredential{Sources: map[string]ports.CredentialBroker{"api.example": b}, Grant: mintAllowAll, Auditor: aud, Clock: clk}, b, aud, clk
}

var mintReq = ports.MintRequest{Agent: "spiffe://acme/agent", Audience: "api.example", Tool: "lookup", Task: "t1", SubjectToken: "svid-secret"}

func TestMintCapsTTL(t *testing.T) {
	for _, c := range []struct {
		name   string
		maxTTL time.Duration
		reqTTL time.Duration
		want   time.Duration
	}{
		{"default cap", 0, 0, MaxCredentialTTL},
		{"request above cap", 0, time.Hour, MaxCredentialTTL},
		{"request below cap", 0, 5 * time.Minute, 5 * time.Minute},
		{"configured cap below 15m", 2 * time.Minute, 10 * time.Minute, 2 * time.Minute},
		{"configured cap above 15m is ignored", time.Hour, time.Hour, MaxCredentialTTL},
	} {
		t.Run(c.name, func(t *testing.T) {
			uc, _, _, clk := newMinter(t)
			uc.MaxTTL = c.maxTTL
			r := mintReq
			r.TTL = c.reqTTL
			cred, err := uc.Mint(context.Background(), r)
			if err != nil {
				t.Fatal(err)
			}
			if got := cred.ExpiresAt.Sub(clk.t); got != c.want {
				t.Fatalf("lifetime %v, want %v (the source said 1h)", got, c.want)
			}
		})
	}
}

func TestMintStaticSecretGetsAnExpiry(t *testing.T) {
	uc, b, _, clk := newMinter(t)
	b.TTL = -1 // source reports an expiry in the past...
	uc.Sources["static"] = mintStaticSource{}
	r := mintReq
	r.Audience = "static"
	cred, err := uc.Mint(context.Background(), r)
	if err != nil || cred.ExpiresAt != clk.t.Add(MaxCredentialTTL) {
		t.Fatalf("a credential without expiry must get the cap: %v %v", cred.ExpiresAt, err)
	}
}

type mintStaticSource struct{}

func (mintStaticSource) Mint(context.Context, ports.MintRequest) (ports.Credential, error) {
	return ports.Credential{Header: "X-Api-Key", Value: "k"}, nil
}

func TestMintAudienceBinding(t *testing.T) {
	uc, b, _, _ := newMinter(t)
	b.Audience = "other.example"
	if _, err := uc.Mint(context.Background(), mintReq); !errors.Is(err, ErrAudienceBinding) {
		t.Fatalf("want audience binding error, got %v", err)
	}
	if _, err := uc.Mint(context.Background(), ports.MintRequest{Agent: mintReq.Agent, Audience: "unknown.example"}); !errors.Is(err, ErrUnknownAudience) {
		t.Fatalf("unknown audience must deny, got %v", err)
	}
}

func TestMintCache(t *testing.T) {
	uc, b, aud, clk := newMinter(t)
	ctx := context.Background()
	first, _ := uc.Mint(ctx, mintReq)
	second, _ := uc.Mint(ctx, mintReq)
	if first.Value != second.Value || b.Calls != 1 {
		t.Fatalf("second call must hit the cache: %d source calls", b.Calls)
	}
	other := mintReq
	other.Task = "t2"
	if c, _ := uc.Mint(ctx, other); c.Value == first.Value || b.Calls != 2 {
		t.Fatal("another task must get its own credential")
	}
	clk.t = clk.t.Add(MaxCredentialTTL - 30*time.Second) // inside the refresh window
	if c, _ := uc.Mint(ctx, mintReq); c.Value == first.Value || b.Calls != 3 {
		t.Fatal("a credential close to expiry must be replaced")
	}
	if len(aud.Records) != 4 || aud.Records[1].Detail["cached"] != "true" || aud.Records[0].Action != "credential.mint" {
		t.Fatalf("every issuance, cached or not, must be audited: %+v", aud.Records)
	}
}

func TestMintRateLimit(t *testing.T) {
	uc, _, _, clk := newMinter(t)
	uc.RatePerMinute = 3
	ctx := context.Background()
	for i := range 3 {
		r := mintReq
		r.Task = string(rune('a' + i))
		if _, err := uc.Mint(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	r := mintReq
	r.Task = "z"
	if _, err := uc.Mint(ctx, r); !errors.Is(err, ErrMintRateLimited) {
		t.Fatalf("4th fresh mint in a minute: %v", err)
	}
	if _, err := uc.Mint(ctx, ports.MintRequest{Agent: "spiffe://acme/other", Audience: "api.example"}); err != nil {
		t.Fatalf("the limit is per agent: %v", err)
	}
	clk.t = clk.t.Add(61 * time.Second)
	if _, err := uc.Mint(ctx, r); err != nil {
		t.Fatalf("limit must recover after a minute: %v", err)
	}
}

func TestMintDeniesWithoutGrant(t *testing.T) {
	uc, b, aud, _ := newMinter(t)
	uc.Grant = nil
	if _, err := uc.Mint(context.Background(), mintReq); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("nil grant check must deny: %v", err)
	}
	uc.Grant = func(context.Context, ports.MintRequest) error { return errors.New("tool not in task grant") }
	if _, err := uc.Mint(context.Background(), mintReq); !errors.Is(err, ErrNoGrant) || !strings.Contains(err.Error(), "tool not in task grant") {
		t.Fatalf("grant refusal: %v", err)
	}
	if b.Calls != 0 {
		t.Fatal("a denied request must not reach the source")
	}
	if len(aud.Records) != 2 || aud.Records[0].Action != "credential.deny" {
		t.Fatalf("denials must be audited: %+v", aud.Records)
	}
}

func TestMintFailsClosedWithoutAudit(t *testing.T) {
	uc, _, aud, _ := newMinter(t)
	aud.Err = errors.New("disk full")
	if _, err := uc.Mint(context.Background(), mintReq); !errors.Is(err, ErrMintAudit) {
		t.Fatalf("issuance without audit must be refused: %v", err)
	}
	uc.Auditor = nil
	if _, err := uc.Mint(context.Background(), mintReq); !errors.Is(err, ErrMintAudit) {
		t.Fatalf("no auditor must refuse: %v", err)
	}
}

func TestMintSourceErrorDenies(t *testing.T) {
	uc, b, _, _ := newMinter(t)
	b.Err = errors.New("sts down")
	if _, err := uc.Mint(context.Background(), mintReq); err == nil || !strings.Contains(err.Error(), "sts down") {
		t.Fatalf("source errors deny: %v", err)
	}
	if _, err := uc.Mint(context.Background(), ports.MintRequest{Audience: "api.example"}); err == nil {
		t.Fatal("missing agent must deny")
	}
}

func TestAuditNeverCarriesSecrets(t *testing.T) {
	uc, _, aud, _ := newMinter(t)
	cred, _ := uc.Mint(context.Background(), mintReq)
	for _, r := range aud.Records {
		for _, v := range r.Detail {
			if strings.Contains(v, cred.Value) || strings.Contains(v, "tok-") || strings.Contains(v, mintReq.SubjectToken) {
				t.Fatalf("audit record leaks a secret: %+v", r)
			}
		}
	}
}

func TestMintCacheNeverOutlivesTheRequestedTTL(t *testing.T) {
	uc, b, _, _ := newMinter(t)
	ctx := context.Background()
	long, _ := uc.Mint(ctx, mintReq) // capped at MaxCredentialTTL
	short := mintReq
	short.TTL = 2 * time.Minute
	c, err := uc.Mint(ctx, short)
	if err != nil {
		t.Fatal(err)
	}
	if c.Value == long.Value || b.Calls != 2 {
		t.Fatal("a cached credential living longer than the requested TTL was reused")
	}
	if left := c.ExpiresAt.Sub(uc.Clock.Now()); left > short.TTL {
		t.Fatalf("credential lives %s, requested %s", left, short.TTL)
	}
	// The short credential is reused for the same short request.
	if again, _ := uc.Mint(ctx, short); again.Value != c.Value || b.Calls != 2 {
		t.Fatal("a fresh credential within the requested TTL must be reused")
	}
}
