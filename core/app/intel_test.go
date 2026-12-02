package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports/fakes"
)

var (
	intelT0 = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

	advLangchain = domain.Advisory{
		ID: "GHSA-lc-0001", Severity: domain.SeverityCritical, Modified: intelT0,
		Affected: []domain.AffectedPackage{{Ecosystem: "PyPI", Name: "langchain-community",
			Ranges: []domain.VersionRange{{Introduced: "0", Fixed: "0.2.9"}}}},
	}
	advLangchainLow = domain.Advisory{
		ID: "GHSA-lc-0002", Severity: domain.SeverityLow, Modified: intelT0,
		Affected: []domain.AffectedPackage{{Ecosystem: "PyPI", Name: "langchain_community",
			Ranges: []domain.VersionRange{{Introduced: "0.2.0", Fixed: "0.3.1"}}}},
	}
	advMalicious = domain.Advisory{
		ID: "MAL-2026-1", Malicious: true, Severity: domain.SeverityCritical, Modified: intelT0,
		Affected: []domain.AffectedPackage{{Ecosystem: "npm", Name: "mcp-server-evil"}},
	}
)

func TestSyncIntelReportsNewAndUpdated(t *testing.T) {
	ctx := context.Background()
	store := &fakes.Advisories{Advs: []domain.Advisory{advLangchain}}
	updated := advLangchain
	updated.Modified = intelT0.Add(time.Hour)
	src := &fakes.Advisories{Advs: []domain.Advisory{updated, advLangchainLow, advMalicious}}
	rep, err := (&SyncIntel{Source: src, Store: store}).Sync(ctx, []domain.PackageRef{
		{Ecosystem: "PyPI", Name: "langchain-community", Version: "0.2.5"},
		{Ecosystem: "PyPI", Name: "Langchain_Community", Version: "0.1"}, // same package (PEP 503)
		{Ecosystem: "npm", Name: "mcp-server-evil"},
		{Ecosystem: "npm"}, // no name: ignored
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Packages != 2 || len(rep.New) != 2 || len(rep.Updated) != 1 || rep.Total != 3 {
		t.Fatalf("report = %+v", rep)
	}
	if rep.New[0].ID != "MAL-2026-1" { // sorted by severity, then id
		t.Fatalf("order = %v", rep.New)
	}
	for _, q := range src.Queries[0] {
		if q.Version != "" {
			t.Fatalf("sync must ask for every version, got %+v", q)
		}
	}
	src.Err = errors.New("offline")
	if _, err := (&SyncIntel{Source: src, Store: store}).Sync(ctx, []domain.PackageRef{{Ecosystem: "npm", Name: "x"}}); err == nil {
		t.Fatal("source error swallowed")
	}
}

func TestMatchAdvisories(t *testing.T) {
	pkg := func(eco, name, ver string) domain.Asset {
		return domain.Asset{ID: name + ver, Kind: domain.AssetMCPServer, Properties: map[string]string{
			PropEcosystem: eco, PropPackage: name, PropVersion: ver}}
	}
	assets := []domain.Asset{
		pkg("PyPI", "langchain-community", "0.2.5"), // both advisories
		pkg("PyPI", "langchain-community", "0.3.1"), // fixed
		pkg("PyPI", "langchain-community", ""),      // unpinned: vulns unknown
		pkg("npm", "mcp-server-evil", ""),           // malicious, any version
		{ID: "model", Kind: domain.AssetModel},      // not a package
		pkg("PyPI", "litellm", ""),                  // compromised releases only: needs a version
		pkg("PyPI", "litellm", "1.82.7"),            // a compromised release
	}
	dup := domain.Advisory{ID: "PYSEC-2026-9", Severity: domain.SeverityHigh, Affected: advLangchain.Affected}
	ghsa := advLangchain
	ghsa.Aliases = []string{"PYSEC-2026-9"}
	hijacked := domain.Advisory{ID: "MAL-2026-2", Malicious: true, Affected: []domain.AffectedPackage{{Ecosystem: "PyPI", Name: "litellm", Versions: []string{"1.82.7", "1.82.8"}}}}
	advs := []domain.Advisory{dup, ghsa, advLangchainLow, advMalicious, hijacked}
	got := MatchAdvisories(assets, advs)
	p := got[0].Properties
	if p[PropAdvisories] != "GHSA-lc-0001,GHSA-lc-0002" || p[PropAdvSeverity] != "critical" || p[PropFixedIn] != "0.3.1" {
		t.Fatalf("vulnerable = %+v", p)
	}
	if _, ok := assets[0].Properties[PropAdvisories]; ok {
		t.Fatal("input asset mutated")
	}
	for _, i := range []int{1, 2, 4, 5} {
		if got[i].Properties[PropAdvisories] != "" || got[i].Properties[PropMalicious] != "" {
			t.Fatalf("asset %d wrongly matched: %+v", i, got[i].Properties)
		}
	}
	if got[3].Properties[PropMalicious] != "true" || got[3].Properties[PropMaliciousID] != "MAL-2026-1" {
		t.Fatalf("malicious = %+v", got[3].Properties)
	}
	if got[6].Properties[PropMalicious] != "true" {
		t.Fatalf("compromised release not flagged: %+v", got[6].Properties)
	}
	if n := len(PackagesOf(assets)); n != 6 {
		t.Fatalf("PackagesOf = %d", n)
	}
}

func TestAdvisoryAffects(t *testing.T) {
	a := domain.Advisory{Affected: []domain.AffectedPackage{{Ecosystem: "npm", Name: "x",
		Versions: []string{"0.0.9"},
		Ranges: []domain.VersionRange{
			{Introduced: "1.0.0", Fixed: "1.4.2"},
			{Introduced: "2.0.0-beta.1", LastAffected: "2.1.0"},
			{Introduced: "3.0.0"},
		}}}}
	for v, want := range map[string]bool{
		"0.0.9": true, "0.9.0": false, "1.0.0": true, "1.4.1": true, "1.4.2": false, "1.10.0": false,
		"2.0.0-alpha": false, "2.0.0": true, "2.1.0": true, "2.1.1": false, "3.5.0": true,
	} {
		if got, _ := a.Affects(domain.PackageRef{Ecosystem: "npm", Name: "x", Version: v}); got != want {
			t.Errorf("Affects(%s) = %v, want %v", v, got, want)
		}
	}
	if got, _ := a.Affects(domain.PackageRef{Ecosystem: "npm", Name: "X", Version: "1.0.0"}); got {
		t.Error("npm names are case-sensitive")
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.2.10", "1.2.9", 1}, {"1.0", "1.0.0", 0}, {"v1.2.3", "1.2.3", 0},
		{"1.0.0rc1", "1.0.0", -1}, {"1.0.0.dev1", "1.0.0a1", -1}, {"1.0.0a1", "1.0.0b1", -1},
		{"1.0.0b2", "1.0.0rc1", -1}, {"1.0.post1", "1.0", 1}, {"1.0.0+local", "1.0.0", 0},
		{"0.10.0", "0.9.12", 1}, {"2.0.0-beta.2", "2.0.0-beta.10", -1},
	} {
		if got := domain.CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}
