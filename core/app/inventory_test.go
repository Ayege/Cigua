package app

import (
	"context"
	"errors"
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

func (s *ownedStore) Replace(ctx context.Context, as []domain.Asset) ([]domain.Asset, error) {
	stored, err := s.Assets.Replace(ctx, as)
	for i, a := range stored {
		if o := s.owner[a.ID]; o != "" {
			stored[i].Properties = map[string]string{"owner": o}
		}
	}
	return stored, err
}

// B214: DiscoverAssets keeps the inventory through the AssetStore, which
// replaces what it held, and reports the assets as stored.
func TestDiscoverAssetsStoresTheInventory(t *testing.T) {
	ctx := context.Background()
	vllm := domain.Asset{Kind: domain.AssetEndpoint, Name: "vllm", Location: "ns/vllm"}
	id := AssetID(vllm.Kind, vllm.Location)
	discover := func(store ports.AssetStore) (DiscoveryReport, error) {
		return (&DiscoverAssets{Clock: fakes.Clock{T: t0}, Store: store,
			Sources: []ports.InventorySource{fakes.Source{N: "k8s", Assets: []domain.Asset{vllm}}}}).Discover(ctx)
	}

	store := &ownedStore{owner: map[string]string{id: "ml-team"}}
	_, _ = store.Assets.Replace(ctx, []domain.Asset{{ID: "endpoint-gone", Kind: domain.AssetEndpoint, Name: "gone"}})
	rep, err := discover(store)
	if err != nil {
		t.Fatal(err)
	}
	if held, _ := store.List(ctx); len(held) != 1 || held[0].ID != id {
		t.Fatalf("the store holds %+v, want only %s (the vanished asset removed)", held, id)
	}
	if len(rep.Assets) != 1 || rep.Assets[0].Properties["owner"] != "ml-team" {
		t.Fatalf("the report lists %+v, want the asset as stored, with its owner", rep.Assets)
	}

	if _, err := discover(&fakes.Assets{Err: errors.New("api down")}); err == nil {
		t.Fatal("a store failure is the run's error")
	}
}
