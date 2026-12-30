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

// A count on its own, and an interval, are read from the quote too.
func TestQuoteFormsOfABarForEachTool(t *testing.T) {
	report := "| **28** (87.9% to 100%); modelscan 28, picklescan 25. | 0 (0 to 0.3%) | **5** (0.4%, 0.2 to 1.0) | 3 of 28 (10.7%, 3.7 to 27.2) |\n"
	lo, hi := 87.9, 100.0
	g := func(b bar) group { return group{Title: "Caught, of 28", Better: "higher", Bars: []bar{b}} }
	c := chart{Axis: axis{Max: 100, Step: 20}}
	cases := []struct {
		name string
		b    bar
		ok   bool
	}{
		{"an interval that opens with a percentage is not the share", bar{Name: "a", value: value{28, 28, "**28** (87.9% to 100%)"}, Lo: &lo, Hi: &hi}, true},
		{"a count after a name", bar{Name: "a", value: value{25, 28, "picklescan 25"}}, true},
		{"a count the quote does not show", bar{Name: "a", value: value{26, 28, "picklescan 25"}}, false},
		{"an interval that is not in the quote", bar{Name: "a", value: value{28, 28, "modelscan 28"}, Lo: &lo, Hi: &hi}, false},
		{"an interval with one end", bar{Name: "a", value: value{28, 28, "**28** (87.9% to 100%)"}, Lo: &lo}, false},
		{"a count with its total before the share", bar{Name: "a", value: value{3, 28, "3 of 28 (10.7%, 3.7 to 27.2)"}}, true},
		{"a count with its total and a share that is not the count's", bar{Name: "a", value: value{4, 28, "3 of 28 (10.7%, 3.7 to 27.2)"}}, false},
		{"a bar without a name", bar{value: value{25, 28, "picklescan 25"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyBars(report, c, g(tc.b))
			if (err == nil) != tc.ok {
				t.Fatalf("verifyBars(%+v) = %v, want ok %v", tc.b, err, tc.ok)
			}
		})
	}
	zero, three := 0.0, 0.3
	zeroBar := bar{Name: "a", value: value{0, 1126, "| 0 (0 to 0.3%) |"}, Lo: &zero, Hi: &three}
	if err := verifyBars(report, c, group{Title: "Flagged, of 1,126", Better: "lower", Bars: []bar{zeroBar}}); err != nil {
		t.Fatalf("zero with its interval: %v", err)
	}
	past := bar{Name: "a", value: value{25, 28, "picklescan 25"}}
	if err := verifyBars(report, chart{Axis: axis{Max: 80, Step: 20}}, g(past)); err == nil {
		t.Fatal("a value past the axis maximum is accepted")
	}
	one, ten := 0.2, 1.0
	trailing := bar{Name: "a", value: value{5, 1126, "**5** (0.4%, 0.2 to 1.0)"}, Lo: &one, Hi: &ten}
	if err := verifyBars(report, c, group{Title: "Flagged, of 1,126", Better: "lower", Bars: []bar{trailing}}); err != nil {
		t.Fatalf("an interval end written with a trailing zero: %v", err)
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
