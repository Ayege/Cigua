package main

import (
	"context"
	"log/slog"
	"os"
	"time"

	"github.com/cigua/cigua/adapters/outbound/attest"
	"github.com/cigua/cigua/adapters/outbound/audit"
	"github.com/cigua/cigua/adapters/outbound/sys"
	"github.com/cigua/cigua/core/app"
)

// guardAuditTrail opens the guard's audit log. On S3 each pod writes its own
// chain under the prefix (POD_NAME, else the host name), so replicas never
// race for a sequence number; checkpoints are signed with key and anchored
// in Rekor when rekor is set (Phase 20, G10).
func guardAuditTrail(location, key, rekor string) (*app.AuditTrail, error) {
	writer := os.Getenv("POD_NAME")
	if writer == "" {
		writer, _ = os.Hostname()
	}
	store, err := audit.Open(location, writer, os.Getenv, sys.Clock{})
	if err != nil {
		return nil, err
	}
	trail := &app.AuditTrail{Store: store, Clock: sys.Clock{}, Name: "cigua-guard/" + writer}
	if key == "" {
		return trail, nil
	}
	b, err := os.ReadFile(key) // #nosec G304 -- operator-provided key path
	if err != nil {
		return nil, err
	}
	priv, err := attest.ParsePrivateKey(b)
	if err != nil {
		return nil, err
	}
	trail.Signer = &attest.Signer{Private: priv}
	if rekor != "" {
		trail.Anchor = &attest.Rekor{URL: rekor, Signer: &priv.PublicKey}
	}
	return trail, nil
}

// checkpointLoop signs (and anchors) a checkpoint whenever the log grew.
func checkpointLoop(ctx context.Context, trail *app.AuditTrail, every time.Duration, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	var covered uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			last, ok, err := trail.Store.Last(ctx)
			if err != nil || !ok || last.Seq == covered {
				continue
			}
			cp, err := trail.Checkpoint(ctx)
			if err != nil {
				log.Error("audit checkpoint", "err", err)
				continue
			}
			covered = cp.Seq
			log.Info("audit checkpoint", "seq", cp.Seq, "anchored", trail.Anchor != nil)
		}
	}
}
