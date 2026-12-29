// Command campaigns computes the campaigns of a set of the wild skill test
// (../PROTOCOL.md, "One content, one campaign"):
//
//	go run ./hack/eval/wildskills/campaigns NODES.tsv ADDRESSES.txt MEMBERS.tsv LINKS.tsv
//
// NODES has one line for each skill: id, set (set1, or msb-dev for a malicious
// skill of MalSkillBench's development half), publisher and folder, with a
// header. ADDRESSES holds one address of a campaign a line, as the hand check
// records it, defanged or not. Skills are read and nothing of them is run; only
// ids, the kind of each link and defanged addresses are written.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

type node struct{ id, set, publisher, dir string }

type member struct {
	id, campaign string
	seen         bool
}

type link struct{ a, b, kind, value string }

type texts struct {
	digests []string
	near    []domain.NearSignature
	all     []string // every file, lower case
}

var scriptExts = []string{".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".ps1", ".rb", ".pl", ".php", ".go", ".lua", ".bat", ".cmd"}

// compared says that the file is one the near-copy measure reads.
func compared(name string, raw []byte) bool {
	return strings.EqualFold(name, "SKILL.md") || slices.Contains(scriptExts, strings.ToLower(filepath.Ext(name))) || bytes.HasPrefix(raw, []byte("#!"))
}

func read(dir string) (t texts, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return t, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		raw, err := root.ReadFile(p)
		if err != nil {
			return err
		}
		t.all = append(t.all, strings.ToLower(string(raw)))
		if compared(d.Name(), raw) {
			if ds := domain.FileDigests(raw); ds != nil {
				t.digests = append(t.digests, ds[0])
			}
			if s, ok := domain.NewNearSignature(raw); ok {
				t.near = append(t.near, s)
			}
		}
		return nil
	})
	return t, err
}

func nameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// names says that text holds the address as a whole: not as part of a longer
// name or path element.
func names(text, value string) bool {
	for from := 0; ; {
		i := strings.Index(text[from:], value)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(value)
		longer := end < len(text) && (nameByte(text[end]) || text[end] == '.' && end+1 < len(text) && nameByte(text[end+1]))
		if (start == 0 || !nameByte(text[start-1])) && !longer {
			return true
		}
		from = start + 1
	}
}

func defang(s string) string { return strings.ReplaceAll(s, ".", "[.]") }

// group links the skills and returns those of the set with their campaign,
// named after its first member of the set, and every link between two skills of
// which one is of the set. A campaign with a member of another set is seen.
func group(nodes []node, addresses []string) ([]member, []link, error) {
	values := make([]string, 0, len(addresses))
	for _, a := range addresses {
		_, v, err := app.NormalizeIndicatorAddress(a)
		if err != nil {
			return nil, nil, err
		}
		values = append(values, v)
	}
	all := make([]texts, len(nodes))
	for i, n := range nodes {
		var err error
		if all[i], err = read(n.dir); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", n.id, err)
		}
	}
	has := make([][]string, len(nodes))
	for i := range nodes {
		for _, v := range values {
			if slices.ContainsFunc(all[i].all, func(t string) bool { return names(t, v) }) {
				has[i] = append(has[i], v)
			}
		}
	}
	root := make([]int, len(nodes))
	for i := range root {
		root[i] = i
	}
	find := func(i int) int {
		for root[i] != i {
			root[i], i = root[root[i]], root[i]
		}
		return i
	}
	var links []link
	for i := range nodes {
		for j := i + 1; j < len(nodes); j++ {
			// Two skills of another set link a campaign only through one of this set.
			if nodes[i].set != "set1" && nodes[j].set != "set1" {
				continue
			}
			add := func(kind, value string) {
				links = append(links, link{nodes[i].id, nodes[j].id, kind, value})
				root[find(i)] = find(j)
			}
			if p := nodes[i].publisher; p != "" && strings.EqualFold(p, nodes[j].publisher) {
				add("publisher", "")
			}
			if slices.ContainsFunc(all[i].digests, func(d string) bool { return slices.Contains(all[j].digests, d) }) {
				add("same-text", "")
			} else if slices.ContainsFunc(all[i].near, func(s domain.NearSignature) bool { return slices.ContainsFunc(all[j].near, s.Near) }) {
				add("near-copy", "")
			}
			for _, v := range has[i] {
				if slices.Contains(has[j], v) {
					add("address", defang(v))
				}
			}
		}
	}
	first, seen := map[int]string{}, map[int]bool{}
	for i, n := range nodes {
		r := find(i)
		if n.set != "set1" {
			seen[r] = true
		} else if first[r] == "" || n.id < first[r] {
			first[r] = n.id
		}
	}
	var members []member
	for i, n := range nodes {
		if n.set == "set1" {
			members = append(members, member{n.id, first[find(i)], seen[find(i)]})
		}
	}
	return members, links, nil
}

func lines(path string) ([]string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // a list the person who runs this names
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(strings.Split(string(b), "\n"), func(l string) bool { return strings.TrimSpace(l) == "" }), nil
}

func run(args []string) error {
	if len(args) != 4 {
		return errors.New("usage: campaigns NODES.tsv ADDRESSES.txt MEMBERS.tsv LINKS.tsv")
	}
	rows, err := lines(args[0])
	if err != nil {
		return err
	}
	var nodes []node
	for _, row := range rows[min(1, len(rows)):] {
		f := strings.Split(row, "\t")
		if len(f) != 4 {
			return fmt.Errorf("%s: a line has id, set, publisher and folder", args[0])
		}
		nodes = append(nodes, node{f[0], f[1], f[2], f[3]})
	}
	addresses, err := lines(args[1])
	if err != nil {
		return err
	}
	members, links, err := group(nodes, addresses)
	if err != nil {
		return err
	}
	var m, l strings.Builder
	m.WriteString("id\tcampaign\tseen\n")
	for _, x := range members {
		fmt.Fprintf(&m, "%s\t%s\t%t\n", x.id, x.campaign, x.seen)
	}
	l.WriteString("a\tb\tkind\tvalue\n")
	for _, x := range links {
		fmt.Fprintf(&l, "%s\t%s\t%s\t%s\n", x.a, x.b, x.kind, x.value)
	}
	return errors.Join(os.WriteFile(args[2], []byte(m.String()), 0o600), os.WriteFile(args[3], []byte(l.String()), 0o600)) //nolint:gosec // outputs the person who runs this names
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
