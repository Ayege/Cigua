package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// RulePosture evaluates posture rules over the asset inventory.
const RulePosture = "cigua/posture/decision"

// DiscoverAssets runs inventory sources and stores the merged inventory.
type DiscoverAssets struct {
	Sources []ports.InventorySource
	// Store, when set, keeps the inventory, and the report lists the assets
	// as stored (B214).
	Store ports.AssetStore
	Clock ports.Clock
}

// DiscoveryReport lists assets and per-source errors.
type DiscoveryReport struct {
	Assets       []domain.Asset
	SourceErrors map[string]string
}

// Discover runs all sources; a failing source does not stop the others. A
// run in which a source failed removes no stored asset: what that source
// would have found is unknown, not gone.
func (uc *DiscoverAssets) Discover(ctx context.Context) (DiscoveryReport, error) {
	rep := DiscoveryReport{SourceErrors: map[string]string{}}
	seen := map[string]bool{}
	now := uc.Clock.Now()
	for _, s := range uc.Sources {
		as, err := s.Discover(ctx)
		if err != nil {
			rep.SourceErrors[s.Name()] = err.Error()
		}
		for _, a := range as {
			if a.ID == "" {
				a.ID = AssetID(a.Kind, a.Location)
			}
			if seen[a.ID] {
				continue
			}
			seen[a.ID] = true
			if a.Source == "" {
				a.Source = s.Name()
			}
			if a.Discovered.IsZero() {
				a.Discovered = now
			}
			rep.Assets = append(rep.Assets, a)
		}
	}
	sort.Slice(rep.Assets, func(i, j int) bool { return rep.Assets[i].ID < rep.Assets[j].ID })
	if uc.Store == nil {
		return rep, nil
	}
	stored, err := uc.Store.Replace(ctx, rep.Assets, len(rep.SourceErrors) == 0)
	if err != nil {
		return rep, err
	}
	rep.Assets = stored
	return rep, nil
}

// AssetID is the stable id of an asset: kind + location hash.
func AssetID(k domain.AssetKind, location string) string {
	h := sha256.Sum256([]byte(string(k) + "|" + location))
	return fmt.Sprintf("%s-%s", k, hex.EncodeToString(h[:6]))
}

// EvaluatePosture applies Rego posture rules to assets and returns findings.
type EvaluatePosture struct {
	Policy    ports.PolicyDecider
	Publisher ports.FindingPublisher // optional
	Catalog   *domain.Catalog
	Clock     ports.Clock
	IDs       ports.IDGen
}

// Evaluate returns posture findings for the given assets.
func (uc *EvaluatePosture) Evaluate(ctx context.Context, assets []domain.Asset) ([]domain.Finding, error) {
	in := make([]any, 0, len(assets))
	byID := map[string]domain.Asset{}
	for _, a := range assets {
		byID[a.ID] = a
		props := map[string]any{}
		for k, v := range a.Properties {
			props[k] = v
		}
		in = append(in, map[string]any{
			"id": a.ID, "kind": string(a.Kind), "name": a.Name, "location": a.Location,
			"digest": a.Digest, "source": a.Source, "properties": props,
		})
	}
	dec, err := uc.Policy.Decide(ctx, RulePosture, map[string]any{"assets": in})
	if err != nil {
		return nil, err
	}
	now := uc.Clock.Now()
	var fs []domain.Finding
	for _, v := range asMaps(dec.Extra["violations"]) {
		id := domain.DetectionID(str(v, "detection_id"))
		a := byID[str(v, "asset_id")]
		e, _ := uc.Catalog.Lookup(id)
		sev := uc.Catalog.Severity(id)
		if s, err := domain.ParseSeverity(str(v, "severity")); err == nil && s != domain.SeverityUnknown {
			sev = s
		}
		fs = append(fs, domain.Finding{
			ID: uc.IDs.NewID(), DetectionID: id, Title: e.Title, Category: domain.CategoryPosture,
			Severity: sev, Source: "posture",
			Resource: domain.Resource{Kind: string(a.Kind), Name: a.Name, Location: a.Location, Digest: a.Digest},
			Message:  str(v, "message"), Remediation: str(v, "remediation"), Action: domain.ActionFlag, Time: now,
			Attributes: map[string]string{"asset_id": a.ID},
		})
	}
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].Severity > fs[j].Severity })
	if uc.Publisher != nil && len(fs) > 0 {
		if err := uc.Publisher.Publish(ctx, fs...); err != nil {
			return fs, err
		}
	}
	return fs, nil
}
