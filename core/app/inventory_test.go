package app

import (
	"context"
	"errors"
	"slices"
	"testing"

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

// B214: DiscoverAssets keeps the inventory through the AssetStore and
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
