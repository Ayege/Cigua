package app_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/thureon/thureon/core/app"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
	"github.com/thureon/thureon/core/ports/fakes"
)

type pathScanner struct {
	byPath map[string][]domain.DetectionID
}

func (p pathScanner) Scanners() []ports.ScannerRef {
	return []ports.ScannerRef{{Name: "a"}, {Name: "b", Kinds: []string{"model"}}}
}

func (p pathScanner) Scan(_ context.Context, name string, t ports.ScanTarget) ([]domain.Finding, error) {
	if t.Ref == "broken" {
		return nil, errors.New("crash")
	}
	var out []domain.Finding
	for _, id := range p.byPath[name+":"+t.Ref] {
		out = append(out, domain.Finding{DetectionID: id})
	}
	return out, nil
}

func TestRunScanBench(t *testing.T) {
	sc := pathScanner{byPath: map[string][]domain.DetectionID{
		"a:mal.pkl":    {"TH-SC-001", "TH-SC-009"}, // SC-009 is not scored
		"b:mal.pkl":    {"TH-SC-001"},
		"a:clean.json": {"TH-SC-004"}, // false alarm
	}}
	suite := domain.ScanBenchSuite{Name: "s", IDs: []domain.DetectionID{"TH-SC-001", "TH-SC-004"}, Samples: []domain.ScanBenchSample{
		{ID: "mal", Path: "mal.pkl", Expect: []domain.DetectionID{"TH-SC-001"}},
		{ID: "bypass", Path: "bypass.pkl", Expect: []domain.DetectionID{"TH-SC-001"}},
		{ID: "clean", Path: "clean.json"},
		{ID: "err", Path: "broken"},
	}}
	store := &fakes.Scorecards{}
	uc := &app.RunScanBench{Scanners: sc, Store: store, Clock: fakes.Clock{T: time.Unix(0, 0)}}
	card, err := uc.Run(context.Background(), "all", suite, app.ScanBenchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if card.Errors != 1 || len(card.Detections) != 2 || len(store.Cards) != 1 {
		t.Fatalf("card = %+v", card)
	}
	pkl, _ := card.Score("TH-SC-001")
	if pkl.TP != 1 || pkl.FN != 1 || pkl.TN != 1 || pkl.Misses[0] != "bypass" {
		t.Fatalf("SC-001 = %+v", pkl)
	}
	mcp, _ := card.Score("TH-SC-004")
	if mcp.FP != 1 || mcp.FalseAlarm[0] != "clean" {
		t.Fatalf("SC-004 = %+v", mcp)
	}
	if _, err := uc.Run(context.Background(), "nope", suite, app.ScanBenchOptions{}); err == nil {
		t.Fatal("unknown scanner accepted")
	}
}
