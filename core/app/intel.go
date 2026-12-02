package app

import (
	"context"
	"sort"
	"strings"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// Asset properties that carry package identity (set by inventory sources)
// and advisory matches (set by MatchAdvisories, read by posture rules).
const (
	PropEcosystem   = "ecosystem"
	PropPackage     = "package"
	PropVersion     = "version"
	PropAdvisories  = "advisories"
	PropAdvSeverity = "advisory_severity"
	PropFixedIn     = "fixed_in"
	PropMalicious   = "malicious"
	PropMaliciousID = "malicious_advisories"
)

// SyncIntel refreshes the local threat-intel cache from an advisory source.
// It asks for every advisory of each package (not only the installed
// version), so later scans can match any version offline.
type SyncIntel struct {
	Source ports.AdvisorySource
	Store  ports.AdvisoryStore
}

// IntelReport says what a sync changed.
type IntelReport struct {
	Packages int
	New      []domain.Advisory
	Updated  []domain.Advisory
	Total    int
}

// Sync queries the source for pkgs and stores the result.
func (uc *SyncIntel) Sync(ctx context.Context, pkgs []domain.PackageRef) (IntelReport, error) {
	seen := map[string]bool{}
	var q []domain.PackageRef
	for _, p := range pkgs {
		if p.Name == "" || seen[p.Key()] {
			continue
		}
		seen[p.Key()] = true
		q = append(q, domain.PackageRef{Ecosystem: p.Ecosystem, Name: p.Name})
	}
	rep := IntelReport{Packages: len(q)}
	prev, err := uc.Store.List(ctx)
	if err != nil {
		return rep, err
	}
	known := make(map[string]domain.Advisory, len(prev))
	for _, a := range prev {
		known[a.ID] = a
	}
	advs, err := uc.Source.Query(ctx, q)
	if err != nil {
		return rep, err
	}
	for _, a := range advs {
		old, ok := known[a.ID]
		switch {
		case !ok:
			rep.New = append(rep.New, a)
		case a.Modified.After(old.Modified):
			rep.Updated = append(rep.Updated, a)
		}
	}
	sortAdvisories(rep.New)
	sortAdvisories(rep.Updated)
	if err := uc.Store.Put(ctx, advs...); err != nil {
		return rep, err
	}
	all, err := uc.Store.List(ctx)
	rep.Total = len(all)
	return rep, err
}

func sortAdvisories(as []domain.Advisory) {
	sort.SliceStable(as, func(i, j int) bool {
		if as[i].Severity != as[j].Severity {
			return as[i].Severity > as[j].Severity
		}
		return as[i].ID < as[j].ID
	})
}

// PackagesOf returns the package refs carried by assets.
func PackagesOf(assets []domain.Asset) []domain.PackageRef {
	var out []domain.PackageRef
	for _, a := range assets {
		if p, ok := packageOf(a); ok {
			out = append(out, p)
		}
	}
	return out
}

func packageOf(a domain.Asset) (domain.PackageRef, bool) {
	p := domain.PackageRef{Ecosystem: a.Properties[PropEcosystem], Name: a.Properties[PropPackage], Version: a.Properties[PropVersion]}
	return p, p.Ecosystem != "" && p.Name != ""
}

// MatchAdvisories returns a copy of assets where every package-bearing asset
// is annotated with the advisories that affect its version. Posture rules
// (thureon/posture) turn the annotations into findings.
func MatchAdvisories(assets []domain.Asset, advs []domain.Advisory) []domain.Asset {
	byPkg := map[string][]domain.Advisory{}
	for _, a := range advs {
		for _, ap := range a.Affected {
			k := domain.PackageKey(ap.Ecosystem, ap.Name)
			if l := byPkg[k]; len(l) == 0 || l[len(l)-1].ID != a.ID {
				byPkg[k] = append(l, a)
			}
		}
	}
	out := make([]domain.Asset, len(assets))
	for i, a := range assets {
		out[i] = a
		p, ok := packageOf(a)
		if !ok {
			continue
		}
		var vulns, mal []string
		maxSev := domain.SeverityUnknown
		fixed := ""
		covered := map[string]bool{} // ids and aliases already reported
		for _, adv := range preferGHSA(byPkg[p.Key()]) {
			hit, fix := adv.Affects(p)
			if !hit || covered[adv.ID] {
				continue
			}
			covered[adv.ID] = true
			for _, al := range adv.Aliases {
				covered[al] = true
			}
			if adv.Malicious {
				mal = append(mal, adv.ID)
				continue
			}
			vulns = append(vulns, adv.ID)
			if adv.Severity > maxSev {
				maxSev = adv.Severity
			}
			if fix != "" && (fixed == "" || domain.CompareVersions(fix, fixed) > 0) {
				fixed = fix
			}
		}
		if len(vulns) == 0 && len(mal) == 0 {
			continue
		}
		props := make(map[string]string, len(a.Properties)+5)
		for k, v := range a.Properties {
			props[k] = v
		}
		if len(vulns) > 0 {
			sort.Strings(vulns)
			if maxSev == domain.SeverityUnknown {
				maxSev = domain.SeverityMedium
			}
			props[PropAdvisories] = strings.Join(vulns, ",")
			props[PropAdvSeverity] = maxSev.String()
			if fixed != "" {
				props[PropFixedIn] = fixed
			}
		}
		if len(mal) > 0 {
			sort.Strings(mal)
			props[PropMalicious] = "true"
			props[PropMaliciousID] = strings.Join(mal, ",")
		}
		out[i].Properties = props
	}
	return out
}

// preferGHSA orders GitHub advisories first, so the same flaw published as
// GHSA, PYSEC and CVE is reported once under its GHSA id.
func preferGHSA(advs []domain.Advisory) []domain.Advisory {
	out := append([]domain.Advisory(nil), advs...)
	sort.SliceStable(out, func(i, j int) bool {
		return strings.HasPrefix(out[i].ID, "GHSA-") && !strings.HasPrefix(out[j].ID, "GHSA-")
	})
	return out
}
