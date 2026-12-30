package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNearCopies(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	words := func(from int) string {
		var b strings.Builder
		for i := range 400 {
			fmt.Fprintf(&b, "word%d ", from+i)
		}
		return b.String()
	}
	refs := write("refs", "r1\t"+write("a", words(0))+"\nr2\t"+write("short", "too short")+"\n")
	texts := write("texts", "copy\t"+write("b", strings.ToUpper(words(0))+" one more")+"\nother\t"+write("c", words(1000))+
		"\nshort\t"+filepath.Join(dir, "short")+"\nr1\t"+filepath.Join(dir, "a")+"\n")
	out := filepath.Join(dir, "out")
	if err := run([]string{refs, texts, out}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out) //nolint:gosec // the test's own file
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "copy\tr1\n" {
		t.Fatalf("got %q: want the copy alone, not a text beside itself or one too short to compare", got)
	}
	if err := run([]string{write("bad", "no path\n"), texts, out}); err == nil {
		t.Fatal("a line without a path is accepted")
	}
}
