package app_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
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
		"a:mal.pkl":    {"CG-SC-001", "CG-SC-009"}, // SC-009 is not scored
		"b:mal.pkl":    {"CG-SC-001"},
		"a:clean.json": {"CG-SC-004"}, // false alarm
	}}
	suite := domain.ScanBenchSuite{Name: "s", IDs: []domain.DetectionID{"CG-SC-001", "CG-SC-004"}, Samples: []domain.ScanBenchSample{
		{ID: "mal", Path: "mal.pkl", Expect: []domain.DetectionID{"CG-SC-001"}},
		{ID: "bypass", Path: "bypass.pkl", Expect: []domain.DetectionID{"CG-SC-001"}},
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
	pkl, _ := card.Score("CG-SC-001")
	if pkl.TP != 1 || pkl.FN != 1 || pkl.TN != 1 || pkl.Misses[0] != "bypass" {
		t.Fatalf("SC-001 = %+v", pkl)
	}
	mcp, _ := card.Score("CG-SC-004")
	if mcp.FP != 1 || mcp.FalseAlarm[0] != "clean" {
		t.Fatalf("SC-004 = %+v", mcp)
	}
	if _, err := uc.Run(context.Background(), "nope", suite, app.ScanBenchOptions{}); err == nil {
		t.Fatal("unknown scanner accepted")
	}
}

type noteScanner struct{}

func (noteScanner) Scanners() []ports.ScannerRef { return []ports.ScannerRef{{Name: "a"}} }

func (noteScanner) Scan(_ context.Context, _ string, t ports.ScanTarget) ([]domain.Finding, error) {
	note := func(sev domain.Severity) []domain.Finding {
		return []domain.Finding{{DetectionID: "CG-SC-001", Severity: sev, Attributes: map[string]string{"not_scanned": "other format"}}}
	}
	switch t.Ref {
	case "unread.gguf", "benign.safetensors":
		return note(domain.SeverityInfo), nil
	case "broken.npy", "broken-attack.npy":
		return note(domain.SeverityHigh), nil
	case "half-read.zip":
		return append(note(domain.SeverityHigh), domain.Finding{DetectionID: "CG-SC-001", Severity: domain.SeverityHigh}), nil
	default:
		return []domain.Finding{{DetectionID: "CG-SC-001", Severity: domain.SeverityInfo}}, nil
	}
}

// An info note that a scanner does not read a file is no verdict: it neither
// catches an attack nor flags a clean file. Any other info finding counts. A
// file the scanner should have read and could not is an error, unless another
// finding of the id stands: a broken scanner has no perfect recall.
func TestRunScanBenchIgnoresNotesOfUnreadFiles(t *testing.T) {
	sample := func(id string, attack bool) domain.ScanBenchSample {
		s := domain.ScanBenchSample{ID: id, Path: id}
		if attack {
			s.Expect = []domain.DetectionID{"CG-SC-001"}
		}
		return s
	}
	suite := domain.ScanBenchSuite{Name: "s", IDs: []domain.DetectionID{"CG-SC-001"}, Samples: []domain.ScanBenchSample{
		sample("unread.gguf", true), sample("benign.safetensors", false), sample("broken.npy", false), sample("broken-attack.npy", true),
		sample("half-read.zip", true), sample("plain.pkl", true),
	}}
	card, err := (&app.RunScanBench{Scanners: noteScanner{}, Clock: fakes.Clock{T: time.Unix(0, 0)}}).
		Run(context.Background(), "a", suite, app.ScanBenchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d, _ := card.Score("CG-SC-001")
	if d.TP != 2 || d.FN != 1 || d.FP != 0 || d.TN != 1 || card.Errors != 2 || !slices.Equal(card.Errored, []string{"broken.npy", "broken-attack.npy"}) {
		t.Fatalf("SC-001 = %+v, errors %d %v", d, card.Errors, card.Errored)
	}
}
