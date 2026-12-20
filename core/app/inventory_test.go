package app

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// ownedStore is an AssetStore that keeps what people recorded on a stored
// asset (an owner) and returns it with the asset, as the AIAsset store
// returns the register.
type ownedStore struct {
	fakes.Assets
	owner map[string]string // by asset id
}

func (s *ownedStore) Replace(ctx context.Context, as []domain.Asset, complete bool) ([]domain.Asset, error) {
	stored, err := s.Assets.Replace(ctx, as, complete)
	for i, a := range stored {
		if o := s.owner[a.ID]; o != "" {
			stored[i].Properties = map[string]string{"owner": o}
		}
	}
	return stored, err
}

// DiscoverAssets keeps the inventory through the AssetStore and
// reports the assets as stored. The stored assets that were not found again
// are removed, but not in a run in which a source failed: a failed source
// finds nothing, which does not mean its assets are gone.
func TestDiscoverAssetsStoresTheInventory(t *testing.T) {
	ctx := context.Background()
	vllm := domain.Asset{Kind: domain.AssetEndpoint, Name: "vllm", Location: "ns/vllm"}
	id := AssetID(vllm.Kind, vllm.Location)
	gone := domain.Asset{ID: "endpoint-gone", Kind: domain.AssetEndpoint, Name: "gone"}
	for name, tc := range map[string]struct {
		failing error // of a second source
		held    []string
	}{
		"every source answers: the vanished asset is removed": {held: []string{id}},
		"a source fails: no asset is removed":                 {failing: errors.New("list deployments: forbidden"), held: []string{"endpoint-gone", id}},
	} {
		t.Run(name, func(t *testing.T) {
			store := &ownedStore{owner: map[string]string{id: "ml-team"}}
			_, _ = store.Replace(ctx, []domain.Asset{gone}, true)
			rep, err := (&DiscoverAssets{Clock: fakes.Clock{T: t0}, Store: store, Sources: []ports.InventorySource{
				fakes.Source{N: "files", Assets: []domain.Asset{vllm}}, fakes.Source{N: "kubernetes", Err: tc.failing}}}).Discover(ctx)
			if err != nil {
				t.Fatal(err)
			}
			held, _ := store.List(ctx)
			var ids []string
			for _, a := range held {
				ids = append(ids, a.ID)
			}
			if slices.Sort(tc.held); !slices.Equal(ids, tc.held) {
				t.Fatalf("the store holds %v, want %v", ids, tc.held)
			}
			if len(rep.Assets) != 1 || rep.Assets[0].Properties["owner"] != "ml-team" {
				t.Fatalf("the report lists %+v, want the asset as stored, with its owner", rep.Assets)
			}
			if (rep.SourceErrors["kubernetes"] != "") != (tc.failing != nil) {
				t.Fatalf("source errors %v", rep.SourceErrors)
			}
		})
	}

	_, err := (&DiscoverAssets{Clock: fakes.Clock{T: t0}, Store: &fakes.Assets{Err: errors.New("api down")},
		Sources: []ports.InventorySource{fakes.Source{N: "files", Assets: []domain.Asset{vllm}}}}).Discover(ctx)
	if err == nil {
		t.Fatal("a store failure is the run's error")
	}
}

// Assets that several sources report under one id are merged into
// one: the properties add up, the source listed first wins a conflict
// except that a risk flag's "true" wins, the asset keeps its first source
// and lists every source in "sources", and the digest and earliest
// discovery are kept. What the sources returned is not changed.
func TestDiscoverAssetsMergesBySourceOrder(t *testing.T) {
	wl := func(src string, props map[string]string) domain.Asset {
		return domain.Asset{Kind: domain.AssetEndpoint, Name: "chat", Location: "team-a/deployment/chat", Source: src, Properties: props}
	}
	id := AssetID(domain.AssetEndpoint, "team-a/deployment/chat")
	model := domain.Asset{Kind: domain.AssetModel, Name: "gemma", Location: "team-a/model/gemma", Source: "k8s-aibom"}
	for _, tc := range []struct {
		name    string
		sources [][]domain.Asset
		want    domain.Asset // the merged asset with id
		n       int          // assets in the report
	}{
		{"one source", [][]domain.Asset{{wl("", map[string]string{"engine": "vllm"})}},
			domain.Asset{Source: "s0", Properties: map[string]string{"engine": "vllm"}}, 1},
		{"two sources: union, first wins, both listed",
			[][]domain.Asset{
				{wl("", map[string]string{"engine": "vllm", "exposure": "public"})},
				{wl("k8s-aibom", map[string]string{"engine": "llama.cpp", "models": "gemma"}), model},
			},
			domain.Asset{Source: "s0", Properties: map[string]string{"engine": "vllm", "exposure": "public", "models": "gemma", "sources": "k8s-aibom,s0"}}, 2},
		{"the order of sources decides a conflict",
			[][]domain.Asset{
				{wl("k8s-aibom", map[string]string{"engine": "llama.cpp"})},
				{wl("", map[string]string{"engine": "vllm"})},
			},
			domain.Asset{Source: "k8s-aibom", Properties: map[string]string{"engine": "llama.cpp", "sources": "k8s-aibom,s1"}}, 1},
		{"a risk flag's true wins whatever the order",
			[][]domain.Asset{
				{wl("", map[string]string{"secrets_in_config": "false", "privileged": "true", "cluster_admin": "unknown"})},
				{wl("cisco-aibom", map[string]string{"secrets_in_config": "true", "privileged": "false", "cluster_admin": "true"})},
			},
			domain.Asset{Source: "s0", Properties: map[string]string{"secrets_in_config": "true", "privileged": "true", "cluster_admin": "true", "sources": "cisco-aibom,s0"}}, 1},
		{"a later true that would hide a finding does not win",
			[][]domain.Asset{
				{wl("", map[string]string{"signed": "false", "via_gateway": "false", "cmk": "false", "registered": "false"})},
				{wl("cisco-aibom", map[string]string{"signed": "true", "via_gateway": "true", "cmk": "true", "registered": "true"})},
			},
			domain.Asset{Source: "s0", Properties: map[string]string{"signed": "false", "via_gateway": "false", "cmk": "false", "registered": "false", "sources": "cisco-aibom,s0"}}, 1},
		{"one source twice: merged, one source listed",
			[][]domain.Asset{{wl("", map[string]string{"a": "1"}), wl("", map[string]string{"b": "2"})}},
			domain.Asset{Source: "s0", Properties: map[string]string{"a": "1", "b": "2"}}, 1},
		{"no properties on the first",
			[][]domain.Asset{{wl("", nil)}, {wl("", map[string]string{"b": "2"})}},
			domain.Asset{Source: "s0", Properties: map[string]string{"b": "2", "sources": "s0,s1"}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var srcs []ports.InventorySource
			var before []map[string]string
			for i, as := range tc.sources {
				srcs = append(srcs, fakes.Source{N: "s" + string(rune('0'+i)), Assets: as})
				for _, a := range as {
					before = append(before, maps.Clone(a.Properties))
				}
			}
			rep, err := (&DiscoverAssets{Clock: fakes.Clock{T: t0}, Sources: srcs}).Discover(context.Background())
			if err != nil || len(rep.Assets) != tc.n {
				t.Fatalf("%v %+v", err, rep.Assets)
			}
			i := slices.IndexFunc(rep.Assets, func(a domain.Asset) bool { return a.ID == id })
			got := rep.Assets[i]
			if got.Source != tc.want.Source || !maps.Equal(got.Properties, tc.want.Properties) {
				t.Errorf("merged %+v, want source %s properties %v", got, tc.want.Source, tc.want.Properties)
			}
			k := 0
			for _, as := range tc.sources {
				for _, a := range as {
					if !maps.Equal(a.Properties, before[k]) {
						t.Errorf("source asset changed: %v, was %v", a.Properties, before[k])
					}
					k++
				}
			}
		})
	}
}

// A later source fills a digest the first left empty, and the
// earliest discovery time is kept.
func TestDiscoverAssetsMergeKeepsDigestAndFirstSeen(t *testing.T) {
	a := domain.Asset{Kind: domain.AssetModel, Name: "m", Location: "ns/model/m", Discovered: t0.Add(time.Hour)}
	b := a
	b.Digest, b.Discovered = "sha256:ab", t0
	rep, err := (&DiscoverAssets{Clock: fakes.Clock{T: t0}, Sources: []ports.InventorySource{
		fakes.Source{N: "files", Assets: []domain.Asset{a}}, fakes.Source{N: "aibom", Assets: []domain.Asset{b}}}}).Discover(context.Background())
	if err != nil || len(rep.Assets) != 1 || rep.Assets[0].Digest != "sha256:ab" || !rep.Assets[0].Discovered.Equal(t0) {
		t.Fatalf("%v %+v", err, rep.Assets)
	}
}

// A report about Kubernetes objects joins posture only for the
// objects the inventory found: a finding whose location is an asset's takes
// the asset's kind, name and asset_id (of several assets at one location,
// the first), and the others are counted and left out. The findings passed
// in are not changed.
func TestFindingsOnAssets(t *testing.T) {
	chat := domain.Asset{ID: "endpoint-1", Kind: domain.AssetEndpoint, Name: "chat", Location: "team-a/deployment/chat"}
	agent := domain.Asset{ID: "agent-1", Kind: domain.AssetAgent, Name: "chat-agent", Location: "team-a/deployment/chat"}
	model := domain.Asset{ID: "model-1", Kind: domain.AssetModel, Name: "gemma", Location: "team-a/model/gemma"}
	f := func(loc string) domain.Finding {
		return domain.Finding{Title: "C-0017", Resource: domain.Resource{Kind: "Deployment", Name: "x", Location: loc}, Attributes: map[string]string{"rule_id": "C-0017"}}
	}
	in := []domain.Finding{f("team-a/deployment/chat"), f("web/deployment/shop"), f("team-a/model/gemma"), f("")}
	got, dropped := FindingsOnAssets(in, []domain.Asset{chat, agent, model})
	if dropped != 2 || len(got) != 2 {
		t.Fatalf("kept %+v, dropped %d", got, dropped)
	}
	for i, a := range []domain.Asset{chat, model} {
		r := got[i].Resource
		if r.Kind != string(a.Kind) || r.Name != a.Name || r.Location != a.Location ||
			!maps.Equal(got[i].Attributes, map[string]string{"rule_id": "C-0017", "asset_id": a.ID}) {
			t.Errorf("finding %d: %+v %v, want on %+v", i, r, got[i].Attributes, a)
		}
	}
	if in[0].Resource.Kind != "Deployment" || len(in[0].Attributes) != 1 {
		t.Errorf("input changed: %+v", in[0])
	}
	if got, dropped := FindingsOnAssets(in, nil); len(got) != 0 || dropped != 4 {
		t.Errorf("no assets: %+v %d", got, dropped)
	}
}

// The location every source and report gives a Kubernetes
// object, so their assets merge and findings join them.
func TestObjectLocation(t *testing.T) {
	for _, tc := range []struct{ ns, kind, name, want string }{
		{"team-a", "Deployment", "chat", "team-a/deployment/chat"},
		{"team-a", "model", "ghcr.io/acme/llama:1", "team-a/model/ghcr.io/acme/llama:1"},
		{"", "ClusterRoleBinding", "ml-admins", "clusterrolebinding/ml-admins"},
	} {
		if got := ObjectLocation(tc.ns, tc.kind, tc.name); got != tc.want {
			t.Errorf("ObjectLocation(%q, %q, %q) = %q, want %q", tc.ns, tc.kind, tc.name, got, tc.want)
		}
	}
}

// Unread files add up by kind over the sources that can tell, also from a
// source that failed part way; a source that cannot tell adds nothing.
func TestDiscoverAssetsUnread(t *testing.T) {
	partial := func(n string, err error, u ...domain.UnreadInput) ports.InventorySource {
		return fakes.PartialSource{Source: fakes.Source{N: n, Err: err, Assets: []domain.Asset{{Kind: domain.AssetModel, Name: n, Location: n}}}, Unread: u}
	}
	code, docker := func(n int) domain.UnreadInput { return domain.UnreadInput{Kind: "source code files", Files: n} }, domain.UnreadInput{Kind: "Dockerfiles", Files: 1}
	rep, err := (&DiscoverAssets{Clock: fakes.Clock{T: t0}, Sources: []ports.InventorySource{
		partial("a", nil, code(2)), fakes.Source{N: "cluster"}, partial("b", errors.New("walk stopped"), docker, code(3)),
	}}).Discover(context.Background())
	if err != nil || len(rep.Assets) != 2 || rep.SourceErrors["b"] == "" {
		t.Fatalf("%v %+v", err, rep)
	}
	if got := UnreadSummary(rep.Unread); got != "source code files (5), Dockerfiles (1)" {
		t.Errorf("summary %q", got)
	}
	failed := DiscoveryReport{Unread: rep.Unread, SourceErrors: map[string]string{"kubernetes": "x", "filesystem": "open /home/me: denied"}}
	if got, want := failed.NotRead(), "source code files (5), Dockerfiles (1); source filesystem failed, so its list may be short; source kubernetes failed, so its list may be short"; got != want {
		t.Errorf("not read %q, want %q", got, want)
	}
	if got := (DiscoveryReport{}).NotRead(); got != "" {
		t.Errorf("nothing unread and no failure, yet %q", got)
	}
	if got := UnreadSummary(nil); got != "" {
		t.Errorf("summary of nothing %q", got)
	}
}
