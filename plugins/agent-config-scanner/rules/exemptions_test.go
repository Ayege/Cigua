package rules

import (
	_ "embed"
	"strings"
	"testing"
)

//go:embed testdata/exemptions.txt
var exemptions string

// Skills whose text or script looks like one that the rules excuse, with the one thing in it that makes it a theft, and
// the harmless ones beside them.
func TestAnExemptionDoesNotExcuseATheft(t *testing.T) {
	skills := strings.Split(exemptions, "\n== ")[1:]
	if len(skills) < 579 {
		t.Fatalf("%d skills are in the list", len(skills))
	}
	for _, s := range skills {
		head, body, _ := strings.Cut(s, "\n")
		kind, name, _ := strings.Cut(head, " ")
		files := map[string]string{}
		for _, f := range strings.Split("\n"+body, "\n-- ")[1:] {
			path, text, ok := strings.Cut(f, " --\n")
			if !ok {
				t.Fatalf("%s: %q names no file", name, path)
			}
			files["s/"+path] = text + "\n"
		}
		t.Run(name, func(t *testing.T) {
			if files["s/SKILL.md"] == "" || kind != "stopped" && kind != "ordinary" {
				t.Fatalf("%q is no skill of the list", head)
			}
			if fs := scanDir(t, writeSkill(t, files)); stopped(fs) != (kind == "stopped") {
				t.Errorf("want it %s: %+v", kind, fs)
			}
		})
	}
}
