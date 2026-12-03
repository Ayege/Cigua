package main

import (
	"testing"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/catalog"
)

// Every red-team API the provider catalog names has a target (ADR-0037).
func TestCatalogRedteamAPIsBuild(t *testing.T) {
	env := &cli.Env{Getenv: func(string) string { return "" }}
	for _, p := range catalog.Providers() {
		if p.Redteam == "" {
			continue
		}
		tf := targetFlags{url: p.BaseURL, api: p.Redteam, model: "m"}
		if _, err := tf.build(env); err != nil {
			t.Errorf("provider %s: --api %s: %v", p.ID, p.Redteam, err)
		}
	}
}
