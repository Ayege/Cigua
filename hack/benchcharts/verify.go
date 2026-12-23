package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// verify checks a chart against its report: every quote is in the report,
// every quote shows its count, a percentage beside the count is n/of to one
// decimal, the totals of a group agree with each other and with its title,
// and every value fits on the axis.
func verify(root string, c chart) error {
	b, err := os.ReadFile(filepath.Join(root, c.Source))
	if err != nil {
		return err
	}
	report := string(b)
	if c.Axis.Max <= 0 || c.Axis.Step <= 0 || c.Axis.Max%c.Axis.Step != 0 {
		return fmt.Errorf("axis %d/%d: the step must divide the maximum", c.Axis.Max, c.Axis.Step)
	}
	if len(c.Groups) == 0 {
		return fmt.Errorf("no groups")
	}
	for _, g := range c.Groups {
		if g.Better != "higher" && g.Better != "lower" {
			return fmt.Errorf("%q: better is %q, want higher or lower", g.Title, g.Better)
		}
		if !strings.Contains(g.Title, "of "+thousands(g.Before.Of)) {
			return fmt.Errorf("%q: the title does not name the total %s", g.Title, thousands(g.Before.Of))
		}
		vals := []value{g.Before, g.After}
		for _, r := range g.Refs {
			vals = append(vals, r.value)
		}
		for _, v := range vals {
			if v.Of != g.Before.Of {
				return fmt.Errorf("%q: totals differ (%d and %d)", g.Title, v.Of, g.Before.Of)
			}
			if err := quoted(report, v); err != nil {
				return fmt.Errorf("%q: %w", g.Title, err)
			}
			if v.pct() > float64(c.Axis.Max) {
				return fmt.Errorf("%q: %d of %d is past the axis maximum %d%%", g.Title, v.N, v.Of, c.Axis.Max)
			}
		}
	}
	return nil
}

// quoted checks that the report holds the quote and that the quote shows
// the value: as "N (P%" (N may be bold), where P must be N/Of to one
// decimal, or else as a table cell "| N |".
func quoted(report string, v value) error {
	if v.Of <= 0 || v.N < 0 || v.N > v.Of {
		return fmt.Errorf("%d of %d is not a count out of a total", v.N, v.Of)
	}
	if v.Quote == "" || !strings.Contains(report, v.Quote) {
		return fmt.Errorf("quote %q is not in the report", v.Quote)
	}
	n := regexp.QuoteMeta(thousands(v.N))
	withPct := regexp.MustCompile(`(?:^|[^\d.,*])(?:\*\*)?` + n + `(?:\*\*)? \((\d+(?:\.\d+)?)%`)
	if m := withPct.FindStringSubmatch(v.Quote); m != nil {
		if want := strconv.FormatFloat(v.pct(), 'f', 1, 64); m[1] != want {
			return fmt.Errorf("quote %q shows %s%%, but %d of %d is %s%%", v.Quote, m[1], v.N, v.Of, want)
		}
		return nil
	}
	if regexp.MustCompile(`\| (?:\*\*)?` + n + `(?:\*\*)? \|`).MatchString(v.Quote) {
		return nil
	}
	return fmt.Errorf("quote %q does not show %d", v.Quote, v.N)
}

// thousands writes n with a comma between each group of three digits, as
// the reports do.
func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
