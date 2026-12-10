package cli

import (
	"bytes"
	"context"
	"reflect"
	"testing"
)

func TestParseInterspersed(t *testing.T) {
	env := &Env{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}
	fs := Flags(env, "x")
	out := fs.String("sarif", "", "")
	v := fs.Bool("v", false, "")
	pos, err := Parse(fs, []string{"a", "--sarif", "s.json", "b", "-v", "--", "-c"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(pos, []string{"a", "b", "-c"}) || *out != "s.json" || !*v {
		t.Fatalf("pos=%v sarif=%q v=%v", pos, *out, *v)
	}
}

func TestDispatch(t *testing.T) {
	var out bytes.Buffer
	env := &Env{Out: &out, Err: &out}
	got := ""
	a := New(
		Command{Name: "policy test", Run: func(_ context.Context, _ *Env, args []string) int { got = "policy test"; return 0 }},
		Command{Name: "policy", Run: func(_ context.Context, _ *Env, args []string) int { got = "policy"; return 0 }},
	)
	if a.Run(context.Background(), env, []string{"policy", "test", "--x"}) != 0 || got != "policy test" {
		t.Fatalf("longest match failed: %q", got)
	}
	if a.Run(context.Background(), env, []string{"nope"}) != 2 {
		t.Fatal("unknown command must exit 2")
	}
}

// Help separates name and summary by at least two spaces whatever the
// longest name, so hack/refgen can split the table (docs/reference/cli.md).
func TestUsageColumns(t *testing.T) {
	var out bytes.Buffer
	env := &Env{Out: &out, Err: &out}
	New(Command{Name: "a", Summary: "short"}, Command{Name: "a-command-name-over-22", Summary: "long"}).
		Run(context.Background(), env, nil)
	for _, want := range []string{
		"  a                       short\n",
		"  a-command-name-over-22  long\n",
	} {
		if !bytes.Contains(out.Bytes(), []byte(want)) {
			t.Errorf("help lacks %q:\n%s", want, out.String())
		}
	}
}
