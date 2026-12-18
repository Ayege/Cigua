// Command backlog reads docs/backlog.md so that the mechanical steps of
// working the backlog cost no model tokens: checking the intake rules,
// counting what is open, and handing a session only the rows it works on.
//
// Usage: go run ./hack/backlog [-f docs/backlog.md] COMMAND
//
//	check          fail when a row breaks the format or the intake rules
//	stats          open rows by severity, and rows on hold by reason
//	show ID...     the named rows, a few lines each
//	batch N [MAX]  the first MAX (default 4) rows of batch N, high first
//
// A rated table is one whose header has the columns "#", "Severity", "Item",
// "Why it matters" and "Next step". One more column ("Needs", "Area") puts
// its rows on hold: they keep their severity but are not counted as open.
// Batches are the numbered list under "How this list works".
//
// Every command reads the file once and refuses a file with a problem, so a
// session never works from a malformed row. Rows are printed as data: a file
// with control or format characters, or one over 4 MiB, is refused.
//
// Exit status: 0, 1 when the backlog has a problem or lacks what was asked
// for, 2 on a usage or read error.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// maxBytes bounds what is read; the backlog is about 130 KiB.
	maxBytes = 4 << 20
	// gateFrom is the first row number the intake rule of 2026-12-17 applies
	// to: from here on a row is high or medium. Lower rows predate the rule.
	gateFrom = 558
	// batchRows is how many rows one prompt gets unless the caller says.
	batchRows = 4
	// batchSection is the heading whose numbered list names the batches.
	batchSection = "How this list works"
)

// columns every rated table has, in any order after "#".
var required = []string{"#", "Severity", "Item", "Why it matters", "Next step"}

// rank orders severities, highest first; it is also the set of valid ones.
var rank = map[string]int{"high": 0, "medium": 1, "low": 2}

var (
	idRE      = regexp.MustCompile(`^B[1-9][0-9]*$`)
	idInText  = regexp.MustCompile(`\bB[1-9][0-9]*\b`)
	rowLikeRE = regexp.MustCompile(`^\|\s*B[0-9]+\s*\|`)
	batchRE   = regexp.MustCompile(`^([1-9][0-9]*)\. ([^:]+):(.*)$`)
)

type row struct {
	id, section, severity string
	num, line             int
	hold, holdValue       string // the extra column and its cell; "" when counted
	item, why, next       string
}

type batch struct {
	n, line int
	name    string
	ids     []string
}

type backlog struct {
	rows     []row
	byID     map[string]int // id to index in rows
	batches  []batch
	problems []string
}

func (b *backlog) problem(line int, format string, args ...any) {
	b.problems = append(b.problems, fmt.Sprintf("line %d: %s", line, fmt.Sprintf(format, args...)))
}

// table is the header of the rated table being read: column name to index.
type table struct {
	col  map[string]int
	hold string
	n    int
}

// parse reads the backlog in one pass. Format and rule violations are
// collected in problems, so one run reports them all.
func parse(r io.Reader) (*backlog, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxBytes)
	}
	b := &backlog{byID: map[string]int{}}
	var (
		section string
		tab     *table
		cur     *batch // the batch whose list item is being read
	)
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(nil, maxBytes)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if r, ok := unsafeRune(line); ok {
			b.problem(n, "control or format character U+%04X", r)
			continue
		}
		if !strings.HasPrefix(line, "|") {
			tab = nil
			cur = b.batchLine(cur, section, line, n)
			if h, ok := heading(line); ok {
				section = h
			}
			continue
		}
		cur = nil
		cells, ok := splitRow(line)
		switch {
		case !ok:
			b.problem(n, "table line does not end with |")
		case cells[0] == "#":
			tab = b.header(cells, n)
		case separator(cells):
		case tab != nil:
			b.row(tab, cells, section, n)
		case rowLikeRE.MatchString(line):
			b.problem(n, "row outside a rated table (header needs %s)", strings.Join(required, ", "))
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	b.checkBatches()
	return b, nil
}

// unsafeRune reports the first rune that must not reach a terminal or a
// prompt: invalid UTF-8, a control character other than tab, or a format
// character (bidirectional overrides, zero-width characters).
func unsafeRune(s string) (rune, bool) {
	for _, r := range s {
		if r == '\t' {
			continue
		}
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return r, true
		}
	}
	return 0, false
}

func heading(line string) (string, bool) {
	if !strings.HasPrefix(line, "## ") && !strings.HasPrefix(line, "### ") {
		return "", false
	}
	return strings.TrimSpace(strings.TrimLeft(line, "#")), true
}

// splitRow returns the cells of a table line; `\|` is a literal bar.
func splitRow(line string) ([]string, bool) {
	s := strings.TrimSpace(line)
	if len(s) < 2 || s[len(s)-1] != '|' || strings.HasSuffix(s, `\|`) {
		return nil, false
	}
	var (
		cells []string
		cell  strings.Builder
	)
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == '\\' && s[i+1] == '|': // s ends with an unescaped bar, so i+1 exists
			cell.WriteByte('|')
			i++
		case s[i] == '|':
			cells = append(cells, strings.TrimSpace(cell.String()))
			cell.Reset()
		default:
			cell.WriteByte(s[i])
		}
	}
	return cells, true
}

func separator(cells []string) bool {
	for _, c := range cells {
		if c == "" || strings.Trim(c, "-:") != "" {
			return false
		}
	}
	return true
}

// header returns the table a "#" header line starts, or nil (with a
// problem) when it is not a rated table.
func (b *backlog) header(cells []string, line int) *table {
	t := &table{col: make(map[string]int, len(cells)), n: len(cells)}
	for i, c := range cells {
		if _, dup := t.col[c]; dup {
			b.problem(line, "column %q twice", c)
			return nil
		}
		t.col[c] = i
	}
	for _, c := range required {
		if _, ok := t.col[c]; !ok {
			b.problem(line, "header lacks the column %q", c)
			return nil
		}
	}
	switch len(cells) - len(required) {
	case 0:
	case 1:
		for _, c := range cells {
			if _, std := indexOf(required, c); !std {
				t.hold = c
			}
		}
	default:
		b.problem(line, "header has more than one column beyond %s", strings.Join(required, ", "))
		return nil
	}
	return t
}

func indexOf(list []string, s string) (int, bool) {
	for i, v := range list {
		if v == s {
			return i, true
		}
	}
	return 0, false
}

func (b *backlog) row(t *table, cells []string, section string, line int) {
	if len(cells) != t.n {
		b.problem(line, "%d cells, the header has %d (write a bar inside a cell as \\|)", len(cells), t.n)
		return
	}
	r := row{
		id: cells[t.col["#"]], section: section, line: line, hold: t.hold,
		severity: cells[t.col["Severity"]], item: cells[t.col["Item"]],
		why: cells[t.col["Why it matters"]], next: cells[t.col["Next step"]],
	}
	if !idRE.MatchString(r.id) {
		b.problem(line, "row id %q is not B and a number", r.id)
		return
	}
	// The id is "B" and digits only; a number too long for int is a problem.
	num, err := strconv.Atoi(r.id[1:])
	if err != nil {
		b.problem(line, "row id %q is out of range", r.id)
		return
	}
	r.num = num
	if first, dup := b.byID[r.id]; dup {
		b.problem(line, "%s is also on line %d", r.id, b.rows[first].line)
		return
	}
	if _, ok := rank[r.severity]; !ok {
		b.problem(line, "%s: severity %q is not high, medium or low", r.id, r.severity)
		return
	}
	if r.item == "" || r.why == "" || r.next == "" {
		b.problem(line, "%s: item, why it matters and next step must all be filled", r.id)
		return
	}
	if t.hold != "" {
		if r.holdValue = cells[t.col[t.hold]]; r.holdValue == "" {
			b.problem(line, "%s: %q is empty", r.id, t.hold)
			return
		}
	}
	if r.num >= gateFrom && r.severity == "low" {
		b.problem(line, "%s: a new row is high or medium; fix a smaller defect in the change that found it, or drop it", r.id)
		return
	}
	b.byID[r.id] = len(b.rows)
	b.rows = append(b.rows, r)
}

// batchLine reads one line of the numbered batch list and returns the batch
// a following indented line would continue.
func (b *backlog) batchLine(cur *batch, section, line string, n int) *batch {
	if section != batchSection {
		return nil
	}
	if m := batchRE.FindStringSubmatch(line); m != nil {
		num, err := strconv.Atoi(m[1])
		if err != nil {
			b.problem(n, "batch number %q is out of range", m[1])
			return nil
		}
		b.batches = append(b.batches, batch{n: num, line: n, name: strings.TrimSpace(m[2]), ids: idInText.FindAllString(m[3], -1)})
		return &b.batches[len(b.batches)-1]
	}
	if cur != nil && strings.HasPrefix(line, " ") && strings.TrimSpace(line) != "" {
		// cur points into b.batches; it stays valid because nothing is
		// appended between a list item and its continuation lines.
		cur.ids = append(cur.ids, idInText.FindAllString(line, -1)...)
		return cur
	}
	return nil
}

// checkBatches keeps the batch list usable as written: every row it names
// is open and counted, and no number or row appears twice.
func (b *backlog) checkBatches() {
	inBatch := map[string]int{}
	numbers := map[int]bool{}
	for _, bt := range b.batches {
		if numbers[bt.n] {
			b.problem(bt.line, "batch %d is listed twice", bt.n)
		}
		numbers[bt.n] = true
		for _, id := range bt.ids {
			i, open := b.byID[id]
			switch {
			case !open:
				b.problem(bt.line, "batch %d names %s, which is not an open row", bt.n, id)
			case b.rows[i].hold != "":
				b.problem(bt.line, "batch %d names %s, which is on hold (%s: %s)", bt.n, id, b.rows[i].hold, b.rows[i].holdValue)
			case inBatch[id] != 0:
				b.problem(bt.line, "%s is in batch %d and batch %d", id, inBatch[id], bt.n)
			}
			inBatch[id] = bt.n
		}
	}
}

// bySeverity sorts row indexes high first, then by row number.
func (b *backlog) bySeverity(idx []int) {
	sort.Slice(idx, func(i, j int) bool {
		x, y := b.rows[idx[i]], b.rows[idx[j]]
		if rank[x.severity] != rank[y.severity] {
			return rank[x.severity] < rank[y.severity]
		}
		return x.num < y.num
	})
}

func (b *backlog) stats(w io.Writer) {
	open := map[string]int{}
	held := map[string]int{}
	for _, r := range b.rows {
		if r.hold == "" {
			open[r.severity]++
		} else {
			held[r.hold]++
		}
	}
	fmt.Fprintf(w, "open: %d high, %d medium, %d low\n", open["high"], open["medium"], open["low"])
	reasons := make([]string, 0, len(held))
	for h := range held {
		reasons = append(reasons, h)
	}
	sort.Strings(reasons)
	for _, h := range reasons {
		fmt.Fprintf(w, "on hold (%s): %d\n", h, held[h])
	}
}

func (b *backlog) print(w io.Writer, idx []int) {
	for _, i := range idx {
		r := b.rows[i]
		fmt.Fprintf(w, "%s [%s] %s (%s, line %d)\n", r.id, r.severity, r.item, r.section, r.line)
		if r.hold != "" {
			fmt.Fprintf(w, "  %s: %s\n", strings.ToLower(r.hold), r.holdValue)
		}
		fmt.Fprintf(w, "  why: %s\n  next: %s\n", r.why, r.next)
	}
}

// show prints the named rows in the order asked for, each once.
func (b *backlog) show(w, errw io.Writer, ids []string) int {
	var idx []int
	seen := map[string]bool{}
	status := 0
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		i, ok := b.byID[id]
		switch {
		case !idRE.MatchString(id):
			fmt.Fprintf(errw, "backlog: %q is not a row id\n", id)
			return 2
		case !ok:
			fmt.Fprintf(errw, "backlog: %s is not an open row\n", id)
			status = 1
		default:
			idx = append(idx, i)
		}
	}
	b.print(w, idx)
	return status
}

// batchRowsOf prints the first max rows of batch n, high severity first.
func (b *backlog) batchRowsOf(w, errw io.Writer, n, max int) int {
	for _, bt := range b.batches {
		if bt.n != n {
			continue
		}
		idx := make([]int, 0, len(bt.ids))
		for _, id := range bt.ids {
			idx = append(idx, b.byID[id]) // checkBatches made sure each is open
		}
		b.bySeverity(idx)
		if len(idx) > max {
			fmt.Fprintf(w, "batch %d, %s: %d of %d rows\n", n, bt.name, max, len(idx))
			idx = idx[:max]
		} else {
			fmt.Fprintf(w, "batch %d, %s: %d rows\n", n, bt.name, len(idx))
		}
		b.print(w, idx)
		return 0
	}
	fmt.Fprintf(errw, "backlog: there is no batch %d\n", n)
	return 1
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("backlog", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("f", "docs/backlog.md", "the backlog file")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: backlog [-f file] check | stats | show ID... | batch N [MAX]")
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fs.Usage()
		return 2
	}
	cmd, rest := rest[0], rest[1:]
	n, max := 0, batchRows
	switch {
	case (cmd == "check" || cmd == "stats") && len(rest) == 0:
	case cmd == "show" && len(rest) > 0:
	case cmd == "batch" && (len(rest) == 1 || len(rest) == 2):
		var err error
		if n, err = strconv.Atoi(rest[0]); err != nil || n < 1 {
			fs.Usage()
			return 2
		}
		if len(rest) == 2 {
			if max, err = strconv.Atoi(rest[1]); err != nil || max < 1 {
				fs.Usage()
				return 2
			}
		}
	default:
		fs.Usage()
		return 2
	}

	f, err := os.Open(*path)
	if err != nil {
		fmt.Fprintln(stderr, "backlog:", err)
		return 2
	}
	defer f.Close()
	b, err := parse(f)
	if err != nil {
		fmt.Fprintf(stderr, "backlog: %s: %v\n", *path, err)
		return 2
	}
	if len(b.rows) == 0 && len(b.problems) == 0 {
		// A truncated or emptied file has nothing wrong in it and nothing
		// in it: it must not pass as a clean backlog.
		b.problems = append(b.problems, "no rated row found: the file is empty, truncated or not a backlog")
	}
	if len(b.problems) > 0 {
		for _, p := range b.problems {
			fmt.Fprintf(stderr, "%s: %s\n", *path, p)
		}
		fmt.Fprintf(stderr, "backlog: %d problems\n", len(b.problems))
		return 1
	}
	switch cmd {
	case "check":
		fmt.Fprintf(stdout, "backlog: %d rows, %d batches, no problems\n", len(b.rows), len(b.batches))
	case "stats":
		b.stats(stdout)
	case "show":
		return b.show(stdout, stderr, rest)
	case "batch":
		return b.batchRowsOf(stdout, stderr, n, max)
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
