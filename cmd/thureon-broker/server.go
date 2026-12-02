package main

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/thureon/thureon/adapters/outbound/credentials"
	"github.com/thureon/thureon/core/app"
	"github.com/thureon/thureon/core/ports"
)

// server is the broker's HTTP API. Every request arrives over mTLS; the
// caller must be an allowed SPIFFE id (the guard), never an agent.
type server struct {
	mint    *app.MintCredential
	callers []string // SPIFFE id patterns allowed to request mints
	log     *slog.Logger
	mints   *prometheus.CounterVec
	latency prometheus.Histogram
}

func newServer(mint *app.MintCredential, callers []string, log *slog.Logger, reg prometheus.Registerer) *server {
	s := &server{mint: mint, callers: callers, log: log,
		mints: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "thureon_broker_mints_total",
			Help: "Credential requests by result (issued, denied, rate_limited, error)."}, []string{"result", "audience"}),
		latency: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "thureon_broker_mint_seconds",
			Help: "Time to answer a credential request.", Buckets: prometheus.DefBuckets}),
	}
	if reg != nil {
		reg.MustRegister(s.mints, s.latency)
	}
	return s
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/mint", s.handleMint)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	return mux
}

func (s *server) handleMint(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	defer func() { s.latency.Observe(time.Since(start).Seconds()) }()
	caller := ""
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		caller = credentials.SPIFFEID(r.TLS.PeerCertificates[0])
	}
	// The TLS config already checked the caller; check again so a
	// misconfigured listener can never serve mints.
	if caller == "" || !credentials.MatchID(s.callers, caller) {
		s.reply(w, http.StatusForbidden, credentials.MintResponseJSON{Error: "caller is not allowed to request credentials"})
		s.log.Warn("mint refused: caller not allowed", "caller", caller)
		return
	}
	var in credentials.MintRequestJSON
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		s.reply(w, http.StatusBadRequest, credentials.MintResponseJSON{Error: "malformed request"})
		return
	}
	if !strings.HasPrefix(in.Agent, "spiffe://") || in.Audience == "" {
		s.reply(w, http.StatusBadRequest, credentials.MintResponseJSON{Error: "agent must be a SPIFFE id and audience is required"})
		return
	}
	c, err := s.mint.Mint(r.Context(), ports.MintRequest{Agent: in.Agent, Audience: in.Audience, Tool: in.Tool, Task: in.Task,
		TTL: time.Duration(in.TTLSeconds) * time.Second, SubjectToken: in.SubjectToken})
	status, result := http.StatusOK, "issued"
	switch {
	case err == nil:
	case errors.Is(err, app.ErrNoGrant), errors.Is(err, app.ErrUnknownAudience):
		status, result = http.StatusForbidden, "denied"
	case errors.Is(err, app.ErrMintRateLimited):
		status, result = http.StatusTooManyRequests, "rate_limited"
	case errors.Is(err, app.ErrMintAudit):
		status, result = http.StatusServiceUnavailable, "error"
	default:
		status, result = http.StatusBadGateway, "error"
	}
	s.mints.WithLabelValues(result, in.Audience).Inc()
	// Never log credential values, subject tokens or source error bodies
	// (sources already strip them from errors).
	attrs := []any{"caller", caller, "agent", in.Agent, "audience", in.Audience, "tool", in.Tool, "task", in.Task, "result", result}
	if err != nil {
		s.log.Warn("mint refused", append(attrs, "err", err.Error())...)
		s.reply(w, status, credentials.MintResponseJSON{Error: err.Error()})
		return
	}
	s.log.Info("credential issued", append(attrs, "credential_id", c.ID, "expires_at", c.ExpiresAt)...)
	s.reply(w, status, credentials.MintResponseJSON{ID: c.ID, Audience: c.Audience, Header: c.Header, Value: c.Value, Fields: c.Fields, ExpiresAt: c.ExpiresAt})
}

func (s *server) reply(w http.ResponseWriter, status int, v credentials.MintResponseJSON) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
