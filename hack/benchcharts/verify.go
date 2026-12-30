package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// verify checks a chart against its reports: every quote is in the report,
// every quote shows its count, a percentage beside the count is n/of to one
// decimal, an interval is in its quote, the totals of a group agree with
// each other and with its title, and every value and interval fits on the
// axis.
func verify(root string, c chart) error {
	reports := map[string]string{}
	read := func(source string) (string, error) {
		if r, ok := reports[source]; ok {
			return r, nil
		}
		b, err := os.ReadFile(filepath.Join(root, source))
		if err != nil {
			return "", err
		}
		reports[source] = string(b)
		return reports[source], nil
	}
	if _, err := read(c.Source); err != nil {
		return err
	}
	if c.Axis.Max <= 0 || c.Axis.Step <= 0 || c.Axis.Max%c.Axis.Step != 0 {
		return fmt.Errorf("axis %d/%d: the step must divide the maximum", c.Axis.Max, c.Axis.Step)
	}
	if len(c.Groups) == 0 {
		return fmt.Errorf("no groups")
	}
	for _, g := range c.Groups {
		source := c.Source
		if g.Source != "" {
			source = g.Source
		}
		report, err := read(source)
		if err != nil {
			return err
		}
		if g.Better != "higher" && g.Better != "lower" {
			return fmt.Errorf("%q: better is %q, want higher or lower", g.Title, g.Better)
		}
		if len(g.Bars) > 0 {
			if err := verifyBars(report, c, g); err != nil {
				return fmt.Errorf("%q: %w", g.Title, err)
			}
			continue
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

// verifyBars checks a group of one bar for each tool: one total, named in
// the title, every count quoted from the report, and every interval in its
// bar's quote, around the value and on the axis.
func verifyBars(report string, c chart, g group) error {
	of := g.Bars[0].Of
	if !strings.Contains(g.Title, "of "+thousands(of)) {
		return fmt.Errorf("the title does not name the total %s", thousands(of))
	}
	for _, b := range g.Bars {
		if b.Name == "" {
			return fmt.Errorf("a bar has no name")
		}
		if b.Of != of {
			return fmt.Errorf("totals differ (%d and %d)", b.Of, of)
		}
		if err := quoted(report, b.value); err != nil {
			return err
		}
		top := b.pct()
		if (b.Lo == nil) != (b.Hi == nil) {
			return fmt.Errorf("%s: an interval needs both ends", b.Name)
		}
		if b.Lo != nil {
			if *b.Lo > b.pct()+0.05 || *b.Hi < b.pct()-0.05 {
				return fmt.Errorf("%s: the interval %s to %s does not hold %.1f%%", b.Name, num(*b.Lo), num(*b.Hi), b.pct())
			}
			in := regexp.MustCompile(`(?:^|[^\d.])` + either(*b.Lo) + `%? to ` + either(*b.Hi) + `(?:[^\d.]|$)`)
			if !in.MatchString(b.Quote) {
				return fmt.Errorf("%s: quote %q does not show the interval %s to %s", b.Name, b.Quote, num(*b.Lo), num(*b.Hi))
			}
			top = *b.Hi
		}
		if top > float64(c.Axis.Max) {
			return fmt.Errorf("%s: %.1f%% is past the axis maximum %d%%", b.Name, top, c.Axis.Max)
		}
	}
	return nil
}

// num writes a percentage without trailing zeros.
func num(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// either matches a percentage as the reports write it: without trailing
// zeros ("100") or to one decimal ("1.0").
func either(v float64) string {
	return `(?:` + regexp.QuoteMeta(num(v)) + `|` + regexp.QuoteMeta(strconv.FormatFloat(v, 'f', 1, 64)) + `)`
}

// quoted checks that the report holds the quote and that the quote shows
// the value: as "N (P%" or "N of Of (P%" (N may be bold), where P must be
// N/Of to one decimal unless it opens an interval ("N (P% to Q%)"); or else
// as a table
// cell "| N |"; or else as the count on its own before the end of the
// quote, a bracket or a comma ("modelscan 28", "0 (0 to 0.3%)").
func quoted(report string, v value) error {
	if v.Of <= 0 || v.N < 0 || v.N > v.Of {
		return fmt.Errorf("%d of %d is not a count out of a total", v.N, v.Of)
	}
	if v.Quote == "" || !strings.Contains(report, v.Quote) {
		return fmt.Errorf("quote %q is not in the report", v.Quote)
	}
	n := regexp.QuoteMeta(thousands(v.N))
	withPct := regexp.MustCompile(`(?:^|[^\d.,*])(?:\*\*)?` + n + `(?:\*\*)?(?: of ` + regexp.QuoteMeta(thousands(v.Of)) + `)? \((\d+(?:\.\d+)?)%( to )?`)
	if m := withPct.FindStringSubmatch(v.Quote); m != nil && m[2] == "" {
		if want := strconv.FormatFloat(v.pct(), 'f', 1, 64); m[1] != want {
			return fmt.Errorf("quote %q shows %s%%, but %d of %d is %s%%", v.Quote, m[1], v.N, v.Of, want)
		}
		return nil
	}
	if regexp.MustCompile(`\| (?:\*\*)?` + n + `(?:\*\*)? \|`).MatchString(v.Quote) {
		return nil
	}
	if regexp.MustCompile(`(?:^|[^\d.,*])(?:\*\*)?` + n + `(?:\*\*)?(?:$| \(|[,;])`).MatchString(v.Quote) {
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
