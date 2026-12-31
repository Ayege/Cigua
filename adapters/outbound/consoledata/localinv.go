package consoledata

import (
	"context"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/inbound/console"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// DefaultInventoryTTL is how long a local inventory is reused: discovery
// walks source trees, so it runs far less often than the other sources.
const DefaultInventoryTTL = 5 * time.Minute

// Discoverer runs inventory discovery and posture rules over local paths
// (the same code as `cigua inventory` and `cigua posture`). The command
// wires it, so this package stays free of the scanners and the policy
// engine.
type Discoverer func(ctx context.Context) ([]domain.Asset, []domain.Finding, error)

// localInventory converts a discovery run into the console's model: assets
// as AIAssets without a namespace, posture findings as PolicyReport results.
func (s *Source) localInventory(ctx context.Context) (any, []string) {
	assets, findings, err := s.Discover(ctx)
	if err != nil {
		return inventoryData{}, []string{"local inventory: " + err.Error()}
	}
	return toInventory(assets, findings), nil
}

func toInventory(assets []domain.Asset, findings []domain.Finding) inventoryData {
	var d inventoryData
	for _, a := range assets {
		d.assets = append(d.assets, v1alpha1.AIAsset{Spec: v1alpha1.AIAssetSpec{Kind: string(a.Kind), Name: a.Name,
			Location: a.Location, Digest: a.Digest, Source: a.Source, Properties: a.Properties}})
	}
	for _, f := range findings {
		res := f.Resource.Name
		if f.Resource.Kind != "" {
			res = f.Resource.Kind + "/" + res
		}
		d.findings = append(d.findings, console.ReportResult{Policy: string(f.DetectionID), Rule: f.Title, Result: "fail",
			Severity: strings.ToLower(f.Severity.String()), Message: f.Message, Resource: res, Remediation: f.Remediation, AssetID: f.Attributes[app.AttrAssetID]})
	}
	return d
}

func (s *Source) inventoryTTL() time.Duration {
	switch {
	case s.InventoryTTL != 0:
		return s.InventoryTTL
	case s.CacheTTL < 0:
		return s.CacheTTL
	}
	return DefaultInventoryTTL
}
