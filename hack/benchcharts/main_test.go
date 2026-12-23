package main

import (
	"strings"
	"testing"

	"github.com/ayege/cigua/hack/internal/genfile"
)

const root = "../.."

// The committed charts are what charts.json draws today, and every number
// in charts.json is in its report.
func TestChartsAreCurrent(t *testing.T) {
	files, err := generate(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no chart")
	}
	if stale := genfile.Stale(root, files); len(stale) > 0 {
		t.Fatalf("stale: %v; run `go run ./hack/benchcharts`", stale)
	}
}

func TestQuoteMustBeInTheReport(t *testing.T) {
	report := "| Generated | **467** (28.8%, 26.7 to 31.1) | 280 (17.3%, 15.5 to 19.2) |\n| `lookup` | 35 | 3 (8.6%) | 10 |\n"
	cases := []struct {
		name string
		v    value
		ok   bool
	}{
		{"bold count with its percentage", value{467, 1620, "**467** (28.8%, 26.7 to 31.1)"}, true},
		{"plain count with its percentage", value{280, 1620, "280 (17.3%, 15.5 to 19.2)"}, true},
		{"count as a table cell", value{10, 35, "| 3 (8.6%) | 10 |"}, true},
		{"quote not in the report", value{467, 1620, "467 (28.8%, 26.0 to 31.1)"}, false},
		{"percentage that is not n/of", value{467, 1600, "**467** (28.8%, 26.7 to 31.1)"}, false},
		{"count the quote does not show", value{466, 1620, "**467** (28.8%, 26.7 to 31.1)"}, false},
		{"a longer number that ends in the count", value{67, 1620, "**467** (28.8%, 26.7 to 31.1)"}, false},
		{"empty quote", value{467, 1620, ""}, false},
		{"count above the total", value{30, 20, "| 3 (8.6%) | 10 |"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := quoted(report, tc.v)
			if (err == nil) != tc.ok {
				t.Fatalf("quoted(%+v) = %v, want ok %v", tc.v, err, tc.ok)
			}
		})
	}
}

func TestThousands(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 1620: "1,620", 1234567: "1,234,567"} {
		if got := thousands(n); got != want {
			t.Errorf("thousands(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestBarIsSquareAtTheBaselineAndRoundAtItsEnd(t *testing.T) {
	if p := barPath(150, 10, 0, 16); p != "" {
		t.Fatalf("a bar of zero width is drawn: %q", p)
	}
	if p := barPath(150, 10, 2, 16); strings.Contains(p, "A") {
		t.Fatalf("a bar narrower than the radius has a rounded end: %q", p)
	}
	p := barPath(150, 10, 100, 16)
	if strings.Count(p, "A") != 2 || !strings.HasPrefix(p, "M150.0 10.0H246.0") || !strings.HasSuffix(p, "H150.0Z") {
		t.Fatalf("bar path %q: want two arcs at the data end and a square baseline", p)
	}
}

// Every chart names its tools and says which way is better on each group,
// so no reader depends on colour alone.
func TestEveryGroupSaysWhichWayIsBetter(t *testing.T) {
	files, err := generate(root)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range files {
		s := string(b)
		if !strings.Contains(s, "is better)") || !strings.Contains(s, `role="img"`) || !strings.Contains(s, "<desc") {
			t.Errorf("%s: missing the direction, the role or the description", name)
		}
	}
}
