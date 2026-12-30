package domain

import (
	"strings"
	"testing"
	"time"
)

func TestShellRefuses(t *testing.T) {
	for _, v := range []string{
		`; {0,2}(BB) ([^;/]{1,100}?)(?: Build|\) AppleWebKit)`, `^\s*(?:from|import)\s+([\w.]+)`, `(?i)^[ ]*\$(CONSOLE|CHECKING):`,
		`\b(?:level|self)[ \t]+thread\([^)]*\)[ \t]*;`, "notes (see page 4) | more", "a | | b", "a & ; b", "x*(a|b)",
		"id; echo a(b)", "(id) id", "a;(id)id", "f(x); id",
	} {
		if !ShellRefuses(v) {
			t.Errorf("%q: not refused", v)
		}
	}
	for _, v := range []string{
		"", "a", "x; id", "x | id", "x && id", "$(id)", "`id`", "x\nid", "; id # a(b)", "; id; echo 'a(b)'", "; id; f() { a; }", "; id; a=(b c)", "; id; f(",
		"'; id; echo '", `"; id; echo "`, `"$(id)`, "$(id) a(b)", "`id` a(b)", "a(b)\nid", "; id; [[ a =~ (b) ]]", "; case a in (a) id;; esac", "a) (id)",
		"x*(a); id", "(id)>x ", "& id & &>x ", "(id) 2>&1", "x*($(id))", "; id; echo $((1 + (2)))", "(id)", "((id))", "; id >&2 a(b)", "; if (id) then id; fi", "for ((;;)) do id; done", "a) id", "; ! (id)",
		// A bracket that closes one of the template, and what a shell forgives.
		"& id & ))a(b)(()", ") ; id; a(b)", "; id; ;", ">x & id & >x (a)",
		"a\\", `"\`, "${x:-(a)}",
	} {
		if ShellRefuses(v) {
			t.Errorf("%q: refused", v)
		}
	}
	// Refused bare, and run in one of the quotes.
	for _, v := range []string{"a(b) $(id)", `a(b)'; id #`, `a(b)"; id #`, "a(b) `id`"} {
		if ShellRefuses(v) {
			t.Errorf("%q: refused", v)
		}
	}
}

func TestShellRefusesIsLinear(t *testing.T) {
	for _, unit := range []string{"a ", "a;", "(", "$(", "x*(", "x*(a)", "'", `"'`, `\`, "( ", "<(", "a|", "$(a)", "*(a "} {
		took := func(n int) time.Duration {
			v := strings.Repeat(unit, n/len(unit))
			best := time.Hour
			for range 3 {
				start := time.Now()
				ShellRefuses(v)
				best = min(best, time.Since(start))
			}
			return best
		}
		small, large := took(1<<14), took(1<<18)
		if large > 64*small+20*time.Millisecond {
			t.Errorf("%q: %v for 16 KiB, %v for 256 KiB", unit, small, large)
		}
	}
}

// What stands behind a comment mark cannot make a line an error, in the quoting
// the line was written for.
func FuzzShellRefuses(f *testing.F) {
	for _, s := range []string{"", "(a|b|)", ";;", `"`, "'", "`", "$(", "${x", "\\", "&&", "a)"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		if strings.ContainsAny(v, "\r\n") {
			ShellRefuses(v)
			return
		}
		for _, attack := range []string{"x;id #", "x|id #", `";id;#`, "';id;#", "$(id) #"} {
			if ShellRefuses(attack + v) {
				t.Errorf("%q is refused", attack+v)
			}
		}
	})
}
