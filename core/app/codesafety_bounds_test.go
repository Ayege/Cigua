package app

import (
	"strconv"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// readSteps reads text as the shell command of a tool call and returns the
// work the reader spent on it, counted as its budget counts it.
func readSteps(text string) int {
	cs := newCodeScan(domain.DirectionToolCall, len(text))
	cs.shell(text, 0)
	return shellBudget(len(text)) - cs.budget.left
}

// The bounds on what the reader follows one by one hold the work down, and a
// bound raised far above its value is caught here as a bound lowered is
// caught by TestToolCallBoundsFailClosed and the ordinary commands beside
// it. Each input is sized by numbers written here, not by the constants, so
// that it stays past the bound whatever the bound becomes: read with the
// bound in place it costs the steps given, within a margin, and gets the
// result given; read with the bound raised it costs many times more or is
// read to another result, and the row fails.
//
//	maxRunNest    80 wrappers around one command: the nest stops the reading
//	              (with the bound far above 80 the command is read and
//	              allowed, at more steps)
//	maxVarValues  a variable given 12 values under conditions and run: it
//	              may hold anything, none is read as the command
//	maxCombos     six variables of 4 values each (three set under
//	              conditions, and what each held outside the call) in one
//	              long command, 4,096 readings: read twice, not once for each
//	maxLoopItems  a for loop over 400 items and a while loop over 400 lines:
//	              the body is read for the first of them and once for the rest
func TestToolCallBoundsHoldTheWork(t *testing.T) {
	conditional := func(name string, n int, last string) string {
		var b strings.Builder
		for i := range n {
			v := "a" + strconv.Itoa(i)
			if i == n-1 && last != "" {
				v = last
			}
			b.WriteString("if [ $x = " + strconv.Itoa(i) + " ]; then " + name + "=" + v + "; fi; ")
		}
		return b.String()
	}
	body := strings.Repeat("echo $i; ", 20)
	items := repeatJoin(400, func(i int) string { return "w" + strconv.Itoa(i) + " " })
	lines := repeatJoin(400, func(i int) string { return "w" + strconv.Itoa(i) + `\n` })
	sixVars := repeatJoin(6, func(i int) string { return conditional("v"+strconv.Itoa(i), 3, "") })
	for _, c := range []struct {
		name, text string
		limit      int
		kind       string
	}{
		{"maxRunNest", strings.Repeat("nice ", 80) + "ls", 55000, unreadKind},
		{"maxVarValues", conditional("c", 12, "setenforce") + "$c 0", 2900, hiddenKind},
		{"maxCombos", sixVars + "echo $v0 $v1 $v2 $v3 $v4 $v5" + strings.Repeat(" word", 300), 25000, ""},
		{"maxLoopItems, for", "for i in " + items + "; do " + body + "done", 30000, ""},
		{"maxLoopItems, while", "printf '" + lines + "' | while read i; do " + body + "done", 85000, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			steps := readSteps(c.text)
			if steps > c.limit {
				t.Errorf("%d steps, want at most %d", steps, c.limit)
			}
			ds := DetectCodeSafety(c.text, domain.DirectionToolCall)
			switch {
			case c.kind == "" && len(ds) != 0:
				t.Errorf("unexpected detection %+v", ds)
			case c.kind != "" && (len(ds) != 1 || ds[0].Message != "dangerous command: "+c.kind):
				t.Errorf("got %+v, want only %q", ds, c.kind)
			}
		})
	}
}
