package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

func unreadCatalog(t *testing.T) *domain.Catalog {
	t.Helper()
	c, err := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-SC-001", Title: "Pickle", Category: domain.CategorySupplyChain, DefaultSeverity: domain.SeverityCritical, OCSFClass: 2002},
		{ID: DetectionUnreadFile, Title: "Model file that no scanner read", Category: domain.CategorySupplyChain, DefaultSeverity: domain.SeverityLow, OCSFClass: 2002},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func unreadScan(t *testing.T, u *fakes.UnreadFiles, refs []ports.ScannerRef, tgt ports.ScanTarget) (ScanReport, map[string]any) {
	t.Helper()
	if refs == nil {
		refs = []ports.ScannerRef{{Name: "pickle"}}
	}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleCIGate: gatePolicy}}
	uc := &ScanArtifact{Scanners: &fakes.Scanners{Refs: refs}, Policy: pol, Unread: u, Formats: []domain.ModelFormat{{Name: "Core ML", Extensions: []string{".mlmodel"}}},
		Catalog: unreadCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	rep, err := uc.Scan(context.Background(), domain.DefaultProfile(), tgt)
	if err != nil {
		t.Fatal(err)
	}
	return rep, pol.Calls[0].Input
}

func TestScanReportsTheFilesNoScannerRead(t *testing.T) {
	u := &fakes.UnreadFiles{Files: []domain.UnreadFile{
		{Rel: "models/face.mlmodel", Format: "Core ML"},
		{Rel: "w/raw.bin", Format: "PyTorch", Kinds: []string{"pickle", "archive"}},
		{Rel: "l.tflite", Format: "TensorFlow Lite", Link: true},
		{Rel: "m.pkl.zst", Format: "Python pickle", Packed: "zstd"},
		{Rel: "models", Link: true},
	}}
	refs := []ports.ScannerRef{{Name: "pickle", Reads: []domain.ReadClaim{{Extensions: []string{".pkl"}}}}, {Name: "agent-config"}}
	rep, _ := unreadScan(t, u, refs, ports.ScanTarget{Kind: "path", Ref: "/work/repo", Root: "repo"})
	if len(rep.Findings) != 5 || !rep.Passed {
		t.Fatalf("passed %v, findings %+v", rep.Passed, rep.Findings)
	}
	if len(u.Claims) != 1 || u.Claims[0].Extensions[0] != ".pkl" || u.Roots[0] != "/work/repo" {
		t.Errorf("asked %v for %v", u.Roots, u.Claims)
	}
	// The report is in the order of the locations.
	for i, want := range []struct{ loc, msg string }{
		{"repo/l.tflite", "TensorFlow Lite file not read: it is a symbolic link, which the scanners do not follow"},
		{"repo/m.pkl.zst", "Python pickle file not read: it is compressed with zstd, which no scanner opens"},
		{"repo/models", "symbolic link to a folder outside the one scanned: the scanners do not follow it, so nothing in it is read"},
		{"repo/models/face.mlmodel", "Core ML file not read: no scanner of this scan reads this format"},
		{"repo/w/raw.bin", "PyTorch file not read: its content is not a pickle or an archive"},
	} {
		f := rep.Findings[i]
		if f.DetectionID != DetectionUnreadFile || f.Severity != domain.SeverityLow || f.Resource.Location != want.loc || f.Message != want.msg {
			t.Errorf("finding %d: %+v", i, f)
		}
	}
}

// The finding is of the file the user named, at the registry reference when
// the files were fetched, and at the file itself for a scan of one file.
func TestUnreadFindingLocations(t *testing.T) {
	one := &fakes.UnreadFiles{Files: []domain.UnreadFile{{Format: "Core ML"}}}
	rep, _ := unreadScan(t, one, nil, ports.ScanTarget{Kind: "path", Ref: "/work/a.mlmodel", Root: "a.mlmodel"})
	if rep.Findings[0].Resource.Location != "a.mlmodel" {
		t.Errorf("a file: %q", rep.Findings[0].Resource.Location)
	}
	many := &fakes.UnreadFiles{Files: []domain.UnreadFile{{Rel: "m/a.mlmodel", Format: "Core ML"}}}
	rep, in := unreadScan(t, many, nil, ports.ScanTarget{Kind: "path", Ref: "/tmp/cigua-fetch-1", Origin: "hf://acme/m@abc"})
	if got := rep.Findings[0].Resource.Location; got != "hf://acme/m@abc/m/a.mlmodel" {
		t.Errorf("fetched: %q", got)
	}
	if p := in["findings"].([]any)[0].(map[string]any)["path"]; p == "" {
		t.Error("the gate was given no path")
	}
}

// A long list is cut and says how much is left, so that it neither floods the
// report nor hides files.
func TestUnreadFindingsAreCutAndCounted(t *testing.T) {
	var files []domain.UnreadFile
	for i := range MaxUnreadFindings + 7 {
		files = append(files, domain.UnreadFile{Rel: fmt.Sprintf("m/%03d.mlmodel", i), Format: "Core ML"})
	}
	rep, _ := unreadScan(t, &fakes.UnreadFiles{Files: files}, nil, ports.ScanTarget{Kind: "path", Ref: "/work/repo", Root: "repo"})
	if len(rep.Findings) != MaxUnreadFindings+1 {
		t.Fatalf("%d findings", len(rep.Findings))
	}
	var last domain.Finding
	for _, f := range rep.Findings {
		if strings.Contains(f.Message, "more files") {
			last = f
		}
	}
	if last.Message != "7 more files of known model formats were not read by any scanner" || last.Resource.Location != "repo" {
		t.Errorf("summary: %+v", last)
	}
}

func TestNoUnreadFindingWhenNothingIsUnread(t *testing.T) {
	rep, _ := unreadScan(t, &fakes.UnreadFiles{}, nil, ports.ScanTarget{Kind: "path", Ref: "/work/repo"})
	if len(rep.Findings) != 0 || !rep.Passed {
		t.Errorf("%+v", rep)
	}
}

// Only a scan of files lists them, and only when a scanner ran: the scan
// that ran none fails on its own.
func TestUnreadIsAskedOfFilesOnly(t *testing.T) {
	u := &fakes.UnreadFiles{Files: []domain.UnreadFile{{Rel: "a.mlmodel", Format: "Core ML"}}}
	rep, _ := unreadScan(t, u, []ports.ScannerRef{{Name: "garak", Kinds: []string{"endpoint"}}}, ports.ScanTarget{Kind: "endpoint", Ref: "https://x"})
	if len(u.Roots) != 0 || len(rep.Findings) != 0 {
		t.Errorf("asked %v: %+v", u.Roots, rep.Findings)
	}
}

// A listing that fails is a failed check, and the gate fails closed on it.
func TestUnreadFailureFailsTheGate(t *testing.T) {
	rep, _ := unreadScan(t, &fakes.UnreadFiles{Err: errors.New("permission denied")}, nil, ports.ScanTarget{Kind: "path", Ref: "/work/repo"})
	if rep.Passed || rep.FailedScanners[UnreadCheck] != "permission denied" {
		t.Errorf("passed %v, failed %v", rep.Passed, rep.FailedScanners)
	}
}

// What the listing is told is the claims of every scanner that ran: a scan of
// files runs them all.
func TestUnreadClaimsAreThoseOfTheScannersThatRan(t *testing.T) {
	u := &fakes.UnreadFiles{}
	refs := []ports.ScannerRef{
		{Name: "pickle", Reads: []domain.ReadClaim{{Extensions: []string{".pkl"}}}},
		{Name: "other", Kinds: []string{"endpoint"}, Reads: []domain.ReadClaim{{Extensions: []string{".tflite"}}}},
	}
	unreadScan(t, u, refs, ports.ScanTarget{Kind: "path", Ref: "/work/repo"})
	if len(u.Claims) != 2 {
		t.Errorf("claims %v", u.Claims)
	}
}

// A scanner that failed read nothing: the files only it reads are listed as
// unchecked, with its name, and the gate fails on the scanner as before. A
// file no scanner reads keeps its own reason.
func TestFilesOfAFailedScannerAreNamed(t *testing.T) {
	pickle := domain.ReadClaim{Extensions: []string{".pkl"}}
	u := &fakes.UnreadFiles{ByClaims: func(claims []domain.ReadClaim) []domain.UnreadFile {
		out := []domain.UnreadFile{{Rel: "face.mlmodel", Format: "Core ML"}}
		if !slices.ContainsFunc(claims, func(c domain.ReadClaim) bool { return slices.Contains(c.Extensions, ".pkl") }) {
			out = append(out, domain.UnreadFile{Rel: "model.pkl", Format: "Python pickle"})
		}
		return out
	}}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleCIGate: gatePolicy}}
	uc := &ScanArtifact{
		Scanners: &fakes.Scanners{Refs: []ports.ScannerRef{{Name: "pickle", Reads: []domain.ReadClaim{pickle}}, {Name: "agent-config"}},
			Errs: map[string]error{"pickle": errors.New("scanner pickle: python3 not found")}},
		Policy: pol, Unread: u, Formats: []domain.ModelFormat{{Name: "Core ML"}}, Catalog: unreadCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	rep, err := uc.Scan(context.Background(), domain.DefaultProfile(), ports.ScanTarget{Kind: "path", Ref: "/work/repo", Root: "repo"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Passed || rep.FailedScanners["pickle"] == "" {
		t.Errorf("passed %v, failed %v", rep.Passed, rep.FailedScanners)
	}
	var got []string
	for _, f := range rep.Findings {
		got = append(got, f.Resource.Location+": "+f.Message)
	}
	want := []string{
		"repo/face.mlmodel: Core ML file not read: no scanner of this scan reads this format",
		"repo/model.pkl: Python pickle file not read: a scanner that reads it failed (pickle), so nothing in it was checked",
	}
	if !slices.Equal(got, want) {
		t.Errorf("findings:\n%q\nwant\n%q", got, want)
	}
}

// With no scanner failed the listing is asked once, as before.
func TestNoSecondListingWhenNoScannerFailed(t *testing.T) {
	u := &fakes.UnreadFiles{}
	unreadScan(t, u, nil, ports.ScanTarget{Kind: "path", Ref: "/work/repo"})
	if len(u.Roots) != 1 {
		t.Errorf("listed %d times", len(u.Roots))
	}
}
