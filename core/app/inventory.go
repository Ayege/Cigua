package app

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// RulePosture evaluates posture rules over the asset inventory.
const RulePosture = "cigua/posture/decision"

// DiscoverAssets runs inventory sources and stores the merged inventory.
type DiscoverAssets struct {
	Sources []ports.InventorySource
	// Store, when set, keeps the inventory, and the report lists the assets
	// as stored.
	Store ports.AssetStore
	Clock ports.Clock
}

// DiscoveryReport lists assets, per-source errors and what the sources found
// and did not read.
type DiscoveryReport struct {
	Assets       []domain.Asset
	SourceErrors map[string]string
	// Unread adds up the files of each kind over the sources that can tell
	// (ports.PartialInventorySource). Empty means that no source reported any,
	// not that the inventory is complete.
	Unread []domain.UnreadInput
}

// NotRead says what the inventory did not read, for a document that leaves
// without the terminal's warnings: the unread files, and the sources that
// failed, by name only, because an error can hold a local path. It is empty
// when there is nothing to say.
func (r DiscoveryReport) NotRead() string {
	parts := make([]string, 0, 1+len(r.SourceErrors))
	if files := UnreadSummary(r.Unread); files != "" {
		parts = append(parts, files)
	}
	for _, s := range slices.Sorted(maps.Keys(r.SourceErrors)) {
		parts = append(parts, "source "+s+" failed, so its list may be short")
	}
	return strings.Join(parts, "; ")
}

// UnreadSummary names unread files by kind, "source code files (2),
// Dockerfiles (1)", or is empty when there are none.
func UnreadSummary(unread []domain.UnreadInput) string {
	parts := make([]string, len(unread))
	for i, u := range unread {
		parts[i] = fmt.Sprintf("%s (%d)", u.Kind, u.Files)
	}
	return strings.Join(parts, ", ")
}

// addUnread adds src to dst, one entry a kind, in the order first seen.
func addUnread(dst, src []domain.UnreadInput) []domain.UnreadInput {
	for _, u := range src {
		if i := slices.IndexFunc(dst, func(d domain.UnreadInput) bool { return d.Kind == u.Kind }); i >= 0 {
			dst[i].Files += u.Files
		} else {
			dst = append(dst, u)
		}
	}
	return dst
}

// discoverFrom runs one source, with what it left unread when it can tell.
func discoverFrom(ctx context.Context, s ports.InventorySource) ([]domain.Asset, []domain.UnreadInput, error) {
	if p, ok := s.(ports.PartialInventorySource); ok {
		return p.DiscoverPartial(ctx)
	}
	as, err := s.Discover(ctx)
	return as, nil, err
}

// Discover runs all sources; a failing source does not stop the others. A
// run in which a source failed removes no stored asset: what that source
// would have found is unknown, not gone. Assets reported under one id, by
// one source or several, are merged (mergeAsset).
func (uc *DiscoverAssets) Discover(ctx context.Context) (DiscoveryReport, error) {
	rep := DiscoveryReport{SourceErrors: map[string]string{}}
	at := map[string]int{} // asset id -> index in rep.Assets
	now := uc.Clock.Now()
	for _, s := range uc.Sources {
		as, unread, err := discoverFrom(ctx, s)
		if err != nil {
			rep.SourceErrors[s.Name()] = err.Error()
		}
		rep.Unread = addUnread(rep.Unread, unread)
		for _, a := range as {
			if a.ID == "" {
				a.ID = AssetID(a.Kind, a.Location)
			}
			if a.Source == "" {
				a.Source = s.Name()
			}
			if a.Discovered.IsZero() {
				a.Discovered = now
			}
			if i, ok := at[a.ID]; ok {
				rep.Assets[i] = mergeAsset(rep.Assets[i], a)
				continue
			}
			at[a.ID] = len(rep.Assets)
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

// PropSources lists, comma-separated and sorted, the sources that reported
// an asset when there was more than one.
const PropSources = "sources"

// riskFlags are the properties whose "true" reports a risk a posture rule
// fires on (a literal secret, a privileged or code-executing workload,
// cluster-admin or broad roles, a public dataset, a malicious package). In
// a merge a source that saw the risk outranks one that did not or could
// not, so a later source cannot hide it, while a later "true" of any other
// property (signed, via_gateway, cmk) cannot clear a finding.
var riskFlags = map[string]bool{
	"secrets_in_config": true, "privileged": true, "executes_code": true,
	"cluster_admin": true, "excessive_permissions": true, "public": true,
	PropMalicious: true,
}

// mergeAsset folds src, a later report of dst's asset, into dst: a property
// dst lacks is added, and dst's value wins a conflict, so the order of
// DiscoverAssets.Sources decides, except that a risk flag's "true" wins
// (riskFlags). dst keeps its source, name and location, takes src's digest
// when it has none and the earlier discovery time, and PropSources lists
// both sources when they differ. Neither asset's property map is changed.
func mergeAsset(dst, src domain.Asset) domain.Asset {
	props := maps.Clone(dst.Properties)
	if props == nil {
		props = map[string]string{}
	}
	for k, v := range src.Properties {
		if _, ok := props[k]; k != PropSources && (!ok || riskFlags[k] && v == "true") {
			props[k] = v
		}
	}
	srcs := strings.Split(cmp.Or(props[PropSources], dst.Source), ",")
	if !slices.Contains(srcs, src.Source) {
		srcs = append(srcs, src.Source)
		slices.Sort(srcs)
		props[PropSources] = strings.Join(srcs, ",")
	}
	dst.Properties = props
	if dst.Digest == "" {
		dst.Digest = src.Digest
	}
	if src.Discovered.Before(dst.Discovered) {
		dst.Discovered = src.Discovered
	}
	return dst
}

// AssetID is the stable id of an asset: kind + location hash.
func AssetID(k domain.AssetKind, location string) string {
	h := sha256.Sum256([]byte(string(k) + "|" + location))
	return fmt.Sprintf("%s-%s", k, hex.EncodeToString(h[:6]))
}

// ObjectLocation is the location of a Kubernetes object in the inventory:
// namespace/kind/name with the kind in lower case, or kind/name for a
// cluster-scoped object; a model image a workload runs is an object of kind
// model. The Kubernetes source, k8s-aibom BOMs and Kubescape reports all
// locate an object so, which is what lets DiscoverAssets merge their assets
// and FindingsOnAssets join findings to them.
func ObjectLocation(namespace, kind, name string) string {
	loc := strings.ToLower(kind) + "/" + name
	if namespace != "" {
		loc = namespace + "/" + loc
	}
	return loc
}

// AttrAssetID is the attribute a posture finding names its asset's id in.
const AttrAssetID = "asset_id"

// FindingsOnAssets keeps the findings about an inventoried asset, so that
// another tool's report on Kubernetes objects (Kubescape) joins
// posture only for the AI workloads the inventory found: a finding whose
// resource location is an asset's takes that asset's kind, name and
// asset_id, as a posture finding has them, and the others are left out and
// counted. Of several assets at one location the first is used. The
// findings passed in are not changed. A finding's location was cleaned and
// capped when it was imported (ImportFindings, domain.Finding.Capped), so an
// asset's is cleaned the same way to be compared with it. A location
// equal to an asset's as written joins that asset first, so an asset whose
// location differs only in a format character does not take another's
// findings; and an asset whose cleaned location is past the cap is joined
// only as written, so two long locations with one prefix are not one.
func FindingsOnAssets(fs []domain.Finding, assets []domain.Asset) (kept []domain.Finding, dropped int) {
	exact := make(map[string]domain.Asset, len(assets))
	cleaned := make(map[string]domain.Asset, len(assets))
	for _, a := range assets {
		if _, ok := exact[a.Location]; !ok {
			exact[a.Location] = a
		}
		if k, cut := importedLocation(a.Location); !cut {
			if _, ok := cleaned[k]; !ok {
				cleaned[k] = a
			}
		}
	}
	for _, f := range fs {
		a, ok := exact[f.Resource.Location]
		if !ok {
			k, cut := importedLocation(f.Resource.Location)
			a, ok = cleaned[k]
			ok = ok && !cut
		}
		if !ok || f.Resource.Location == "" {
			dropped++
			continue
		}
		f.Resource.Kind, f.Resource.Name = string(a.Kind), a.Name
		f.Attributes = maps.Clone(f.Attributes)
		if f.Attributes == nil {
			f.Attributes = map[string]string{}
		}
		f.Attributes[AttrAssetID] = a.ID
		kept = append(kept, f)
	}
	return kept, dropped
}

// importedLocation is loc cleaned as an imported finding's is
// (CleanFindingText, domain.CapFieldN), and whether the text bound
// (MaxTextBytes) would cut it.
func importedLocation(loc string) (string, bool) {
	s := domain.CapFieldN(StripInvisible(loc), math.MaxInt)
	return s, len(s) > domain.MaxTextBytes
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
			Attributes: map[string]string{AttrAssetID: a.ID},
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
