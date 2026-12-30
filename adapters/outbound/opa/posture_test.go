package opa_test

import (
	"context"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

// A file name need not be UTF-8, and an asset's id can hold one. The rule
// gets the id's own bytes, so its violation finds the asset again; JSON
// would replace them, and give two assets one id.
func TestPostureKeepsAnIDThatIsNotUTF8(t *testing.T) {
	pol, err := opa.New()
	if err != nil {
		t.Fatal(err)
	}
	uc := &app.EvaluatePosture{Policy: pol, Catalog: catalog.Default(), Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}
	public := map[string]string{"exposure": "public"}
	fs, err := uc.Evaluate(context.Background(), []domain.Asset{
		{ID: "fs:\xfe", Kind: "endpoint", Name: "one", Properties: public},
		{ID: "fs:\xff", Kind: "endpoint", Name: "two", Properties: public},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range fs {
		if f.DetectionID == "CG-POS-001" {
			got[f.Resource.Name] = f.Attributes[app.AttrAssetID]
		}
	}
	if len(got) != 2 || got["one"] != "fs:\xfe" || got["two"] != "fs:\xff" {
		t.Fatalf("findings by asset name %q, want each asset's own id", got)
	}
}
