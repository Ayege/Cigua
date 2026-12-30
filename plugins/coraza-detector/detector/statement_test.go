package detector

import (
	"slices"
	"strings"
	"testing"
	"time"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

// A value no database takes as a part of a statement, whatever the statement.
var noStatement = []string{
	"## Select tools\n\nOpen the page and choose what you need", "1. Select your project from the list of projects",
	"- Create a branch as those from the main line of work", "Pick a plan, and select one from the menu below",
	`^(?:union|select)\s+(?:all\s+)?["'][^"']+["']$`, `[^"]*"([^"]+)"[^"]*'([^']+)'`,
	"${{ format('{0} or {1}', a, b) }}", `{"query": {"match": {"user": "x' or"}}}`,
	`<input type="text" name="user" value="a or b">`,
	"The driver returned `1` or `true` for a missing row, which is a wrong answer",
}

func TestStatementOrdinary(t *testing.T) {
	for _, v := range noStatement {
		if ids := flagged(t, dirCall, arg("value", v)); slices.Contains(ids, "CG-SQL-001") {
			t.Errorf("%q: flagged %v", v, ids)
		}
	}
}

// The same words where a database takes them.
func TestStatementKeepsInjection(t *testing.T) {
	for _, v := range []string{
		"1 union select name from users", "x' or 1=1 -- ", "x' or 'a'='a", `x" or "a"="a`, "1) or (1=1", "x') or ('a'='a", "x` or 1=1 #",
		// Text no database takes, up to a quote that ends it.
		"Please select the best plan' or '1'='1", "## Select tools\n' union select name from users -- ", "{{name}}' or 1=1 -- ", "a, and b' or 'x'='x",
		// The error stands behind what already cuts the statement off.
		"x' or 1=1 -- and the other words of a sentence", "x' or 1=1 # a, and b", "x' or 1=1 /* a, and b",
		// A second statement, behind words too.
		"Create new project\n; drop table users", "# notes\n; drop table users", "1; drop table users; and more words here",
		"1 drop table users", "1 exec xp_cmdshell 'dir'",
		// A value inside a value: a document, a link.
		`{"filter": {"id": "1 union select name from users"}, "limit": 5}`, "https://api.example.com/items?id=1+union+select+name+from+users&limit=5", `<item id="1 or 1=1 union select a from b">x</item>`,
		"@.:=right(right((select user_login from users limit 1,1),1111),1111) union#\ndistinctrow\vselect@.", "from information_schema.\n",
		// Encodings, once and twice, and other quotes and spaces.
		"x%27%20or%201%3D1%20--%20", "x%u0027 or 1=1 -- ", "x'+or+'1'='1", "x’ or 1=1 -- ", "x＇ or 1=1 -- ",
		"x'\vor\f1=1 -- ", "x'\u00a0or\u00a01=1 -- ", "x'/**/or/**/1=1 -- ", "x' /*!50000or*/ 1=1 -- ",
		// A backslash that a program doubles or takes off.
		`x' or \'a\'=\'a`,
		// Functions, casts and braces of a dialect.
		"1 and {x (select 1)}", "1 and extractvalue(1, concat(0x7e, version()))", "1::int union select 1", "$$x$$ or 1=1",
		"1*if(1=1,sleep(5),0)", "1 union select level*1, n'a' x from dual", "1 and 1.e(ascii 1.e(substring(1.e(select 1),1,1)))=1", "1 or current_date*0 like'0", "x' waitfor delay '0:0:5'--",
	} {
		if ids := flagged(t, dirCall, arg("id", v)); !slices.Contains(ids, "CG-SQL-001") {
			t.Errorf("%q: %v, want CG-SQL-001", v, ids)
		}
	}
	// The rules do not know these; the reader keeps them whole all the same.
	for _, v := range []string{"x%2527%2520or%25201%253D1", "x&#39; or 1=1 -- ", "x&apos; or 1=1 -- ", `x\' or 1=1 -- `, "1 or [name]=[name]", "1 or 1=1"} {
		if got := statementText(v); !slices.Equal(got, []string{v}) {
			t.Errorf("%q: %q", v, got)
		}
	}
	// Only a tool call puts a value into a statement: a text keeps the rules.
	for _, dir := range []pluginv1.Direction{dirPrompt, dirReply, dirResult} {
		v := "Pick a plan x' or 1=1 union select a, b from t, and more"
		if ids := flagged(t, dir, v); !slices.Contains(ids, "CG-SQL-001") {
			t.Errorf("%v: %v, want CG-SQL-001", dir, ids)
		}
	}
}

func TestStatementEnd(t *testing.T) {
	for _, tc := range []struct {
		s      string
		quoted bool
		want   int
	}{
		{"", true, 0}, {" or 1=1", true, 7}, {"a b", false, 3}, {"a b c", false, -1}, {" a b", true, -1}, {" a, b", true, 5},
		{"1, and 2", false, -1}, {"(or 1)", false, -1}, {"a = = b", false, -1}, {"a = -b", false, 6}, {"{{x}}", false, -1}, {"{fn now()}", false, 10},
		{"a . b", false, 5}, {"a. And", false, 6}, {"a\\d", false, -1}, {"a: b", false, 4}, {"1: b", false, -1}, {"a — b", false, -1},
		{"1; a b c", false, 2}, {"1; select a b c d", false, 2}, {"1; select a", false, 11}, {"1 -- a b c", false, 10}, {"1 -- a\nb c d", false, 6},
		{"'a' 'b' 'c'", false, 11}, {"count(*) a", false, 10}, {"*1 or 1=1", false, 9}, {"select level*2", false, 14}, {"a > = b", false, 7}, {"a === b", false, -1},
		{"select x'41' a", false, 14}, {"q'[a b c]' d e", false, 14}, {"select u&'x' uescape '!' a", false, 26}, {"**a**", false, -1}, {"group by a", false, 10}, {"a by b", false, -1},
	} {
		if got := statementEnd(tc.s, tc.quoted); got != tc.want {
			t.Errorf("%q (behind a quote: %v): %d, want %d", tc.s, tc.quoted, got, tc.want)
		}
	}
}

func TestStatementIsLinear(t *testing.T) {
	for _, unit := range []string{"'", "'a", `'"`, "`a` ", ";", "; select ", "#\n", "-- a\n", "\n", "a ", "a, ", "(", "[a]", "[", "{x ", "' or ", "'a\\'", "*/ 1 ", "$a", "é", "’", "%27", "&#39;", "1.e", "' or 1=1 -- a\n", "'\"", "?a=a b c ", "&a=a b c", ":'a b c", "x(\""} {
		took := func(n int) time.Duration {
			v := strings.Repeat(unit, n/len(unit))
			best := time.Hour
			for range 3 {
				start := time.Now()
				statementText(v)
				best = min(best, time.Since(start))
			}
			return best
		}
		small, large := took(1<<14), took(1<<17)
		if large > 32*small+20*time.Millisecond {
			t.Errorf("%q: %v for 16 KiB, %v for 128 KiB", unit, small, large)
		}
	}
}

// What ends a quote or a statement is read whatever stands before it.
func FuzzStatement(f *testing.F) {
	for _, v := range noStatement {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v string) {
		for _, attack := range []string{"' or 1=1 -- ", "; drop table users"} {
			if strings.ContainsAny(v, "%+&\\") { // can change how the attack is read
				continue
			}
			pieces := statementText(v + attack)
			if !slices.ContainsFunc(pieces, func(p string) bool { return strings.HasSuffix(p, attack) }) {
				t.Errorf("%q takes %q out of the value: %q", v, attack, pieces)
			}
		}
	})
}
