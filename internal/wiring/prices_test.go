package wiring

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/guard"
)

// A provider's cache prices reach the guard. One left out is nil, which
// prices those tokens as input; a price a cost cannot be added with (below
// zero, not a number, infinite) is left out too.
func TestProviderPrices(t *testing.T) {
	ptr := func(v float64) *float64 { return &v }
	for _, c := range []struct {
		name, prices string
		want         *guard.Price
	}{
		{"all four", `costPer1kInput: "3", costPer1kOutput: "15", costPer1kCacheRead: "0.3", costPer1kCacheWrite: "3.75"`,
			&guard.Price{In: 3, Out: 15, CacheRead: ptr(0.3), CacheWrite: ptr(3.75)}},
		{"no cache prices", `costPer1kInput: "3", costPer1kOutput: "15"`, &guard.Price{In: 3, Out: 15}},
		{"a free cache write", `costPer1kInput: "3", costPer1kCacheWrite: "0"`, &guard.Price{In: 3, CacheWrite: ptr(0)}},
		{"unusable cache prices", `costPer1kInput: "3", costPer1kCacheRead: "-1", costPer1kCacheWrite: "NaN"`, &guard.Price{In: 3}},
		{"unusable prices", `costPer1kInput: "Inf", costPer1kOutput: "-15"`, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			y := "apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata: {name: default}\nspec: {}\n---\n" +
				"apiVersion: cigua.dev/v1beta1\nkind: GatewayPolicy\nmetadata: {name: chat}\nspec:\n  targetRef: chat\n  profile: default\n" +
				"  providers:\n    - {name: m, host: api.example, " + c.prices + "}\n"
			if err := os.WriteFile(filepath.Join(dir, "gp.yaml"), []byte(y), 0o600); err != nil {
				t.Fatal(err)
			}
			sn, err := loadSnapshot(GuardOptions{ConfigDir: dir})
			if err != nil {
				t.Fatal(err)
			}
			got, ok := sn.prices["m"]
			if ok != (c.want != nil) {
				t.Fatalf("priced %v: %+v", ok, got)
			}
			if c.want == nil {
				return
			}
			same := func(a, b *float64) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
			if got.In != c.want.In || got.Out != c.want.Out || !same(got.CacheRead, c.want.CacheRead) || !same(got.CacheWrite, c.want.CacheWrite) {
				t.Fatalf("price %+v, want %+v", got, *c.want)
			}
		})
	}
}
