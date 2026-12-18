package wiring

import (
	"context"
	"log/slog"
	"time"

	"github.com/ayege/cigua/core/ports"
)

// PluginStatusEvery is how often a guard publishes what its detector plugins
// answered (B575). The answers themselves are asked again every five minutes
// (pluginrt), so the operator reads a fresh entry for a plugin that answers
// within PluginStatusMaxAge, and a stale one, from a plugin that stopped
// answering or a guard that stopped, as a plugin that is only configured.
// Publishing again each time also restores entries a replaced ConfigMap lost.
const (
	PluginStatusEvery  = time.Minute
	PluginStatusMaxAge = 15 * time.Minute
)

// PluginStatusPublisher takes the answers of the detector plugins
// (kubestate.PluginStatus).
type PluginStatusPublisher interface {
	Publish(ctx context.Context, answers []ports.DetectorAnswer) error
}

// PublishPluginStatus publishes the detector plugins that answered Describe,
// with when, now and every `every` until ctx ends. A failure is logged when
// it starts and when it ends: the entries then age out and the operator
// rates the plugins as configured, which is the safe error.
func (g *Guard) PublishPluginStatus(ctx context.Context, pub PluginStatusPublisher, every time.Duration) {
	failing := false
	publish := func() {
		answers := g.plugins.Answers()
		if len(answers) == 0 {
			return
		}
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		err := pub.Publish(pctx, answers)
		switch {
		case err != nil && !failing:
			slog.Warn("the detector plugins' status could not be published: the operator's policy review rates them as configured until it can", "err", err)
		case err == nil && failing:
			slog.Info("the detector plugins' status is published again")
		}
		failing = err != nil
	}
	publish()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			publish()
		}
	}
}
