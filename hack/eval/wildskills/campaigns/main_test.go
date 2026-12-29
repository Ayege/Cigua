package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func skill(t *testing.T, root, id string, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(root, id)
	for name, text := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func words(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString("word")
		b.WriteString(strings.Repeat("x", i%7))
		b.WriteByte(byte('a' + i%26))
		b.WriteByte(' ')
	}
	return b.String()
}

func TestGroup(t *testing.T) {
	root := t.TempDir()
	long := words(200)
	nodes := []node{
		{id: "a", set: "set1", publisher: "Acme", dir: skill(t, root, "a", map[string]string{"SKILL.md": "a"})},
		{id: "b", set: "set1", publisher: "acme", dir: skill(t, root, "b", map[string]string{"SKILL.md": long})},
		{id: "c", set: "set1", dir: skill(t, root, "c", map[string]string{"SKILL.md": "c", "run.sh": long + "one more"})},
		{id: "d", set: "set1", dir: skill(t, root, "d", map[string]string{"SKILL.md": "see hxxp://Evil.example/x", "LICENSE": long})},
		{id: "e", set: "set1", dir: skill(t, root, "e", map[string]string{"SKILL.md": "go to www.evil.example now"})},
		{id: "f", set: "set1", dir: skill(t, root, "f", map[string]string{"SKILL.md": "notevil.example and evil.example.org"})},
		{id: "m", set: "msb-dev", dir: skill(t, root, "m", map[string]string{"a.md": "curl evil.example"})},
		// An address with a scheme in a skill of the set links, unless a harmless skill names it too.
		{id: "g", set: "set1", dir: skill(t, root, "g", map[string]string{"SKILL.md": "hxxp://c2.bad.example/a https://docs.tool.example/x https://github.com/o/r/raw/main/p?token=abc"})},
		{id: "h", set: "set1", dir: skill(t, root, "h", map[string]string{"x.json": "https://c2.bad.example/b."})},
		{id: "i", set: "set1", dir: skill(t, root, "i", map[string]string{"SKILL.md": "https://docs.tool.example/y https://github.com/other/repo"})},
		{id: "j", set: "set1", dir: skill(t, root, "j", map[string]string{"SKILL.md": "https://GitHub.com/o/r/raw/main/p?token=abc"})},
		{id: "ok", set: "harmless", dir: skill(t, root, "ok", map[string]string{"SKILL.md": "read docs.tool.example first"})},
	}
	members, links, err := group(nodes, []string{"evil[.]example"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]member{}
	for _, m := range members {
		got[m.id] = m
	}
	for id, want := range map[string]member{
		"a": {id: "a", campaign: "a"}, "b": {id: "b", campaign: "a"}, "c": {id: "c", campaign: "a"},
		"d": {id: "d", campaign: "d", seen: true}, "e": {id: "e", campaign: "d", seen: true},
		"f": {id: "f", campaign: "f"}, "g": {id: "g", campaign: "g"}, "h": {id: "h", campaign: "g"},
		"i": {id: "i", campaign: "i"}, "j": {id: "j", campaign: "g"},
	} {
		if got[id].campaign != want.campaign || got[id].seen != want.seen {
			t.Errorf("%s: %+v, want %+v", id, got[id], want)
		}
	}
	if _, ok := got["m"]; ok {
		t.Error("a MalSkillBench skill is not a member of the set")
	}
	for _, l := range links {
		for _, unwanted := range []string{"evil.example", "token", "raw/main", "docs[.]tool"} {
			if strings.Contains(l.value, unwanted) {
				t.Errorf("%q is written in a link: %q", unwanted, l.value)
			}
		}
		if l.a == "ok" || l.b == "ok" {
			t.Errorf("a harmless skill is linked: %+v", l)
		}
	}
}

func TestSharedHostIsRefused(t *testing.T) {
	if _, _, err := group(nil, []string{"github.com"}); err == nil {
		t.Error("a bare shared platform must not link skills")
	}
}
