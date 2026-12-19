// Command commentlint fails when a code comment carries project history: a
// backlog row number (B123) or a dated note. A comment says why the code is
// the way it is; when and for which row it changed is in git and the backlog.
//
//	go run ./hack/commentlint          # make comment-lint, part of make ci
//	go run ./hack/commentlint -fix     # remove what can be removed mechanically
package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/scanner"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	rowRef = regexp.MustCompile(`\bB[0-9]{1,3}\b`)
	dated  = regexp.MustCompile(`\b20(2[6-9]|[3-9][0-9])-[0-9]{2}-[0-9]{2}\b`)
	group  = regexp.MustCompile(`\(([^()]*)\)`)
	// A reference that is the whole item of a list in parentheses.
	rowItem = regexp.MustCompile(`^(and )?B[0-9]{1,3}((,| and|,? or) B[0-9]{1,3})*( audit| review)?$`)
	// "B123: text" and "B123 (note): text" at the start of a comment.
	lead = regexp.MustCompile(`^(\s*)B[0-9]{1,3}((,| and) B[0-9]{1,3})*( \([^()]*\))?[:,] +`)
)

// skipped paths hold generated code, fixtures or prose, not hand-written
// comments.
var skipped = []string{"hack/commentlint/", "contracts/gen/", "docs/", "deploy/helm/cigua/crds/", "/testdata/", "examples/",
	"conformance/fixtures/", "bench/datasets/", "node_modules/", "sdk/python/src/cigua_sdk/scanapi/",
	"sdk/typescript/src/", "sdk/go/scanapi/"}

var hashFiles = map[string]bool{".py": true, ".sh": true, ".yml": true, ".yaml": true, ".rego": true,
	".toml": true, ".tpl": true, ".mk": true}

// datedFiles are checked for dates. Configuration files state when a pin or
// an upstream fact was checked, which is data and not history.
var datedFiles = map[string]bool{".go": true, ".py": true}

type span struct{ start, end int }

// comments returns the byte ranges of the comments in src, or false when the
// file kind has none this tool reads.
func comments(path string, src []byte) ([]span, bool) {
	base := filepath.Base(path)
	switch ext := filepath.Ext(path); {
	case ext == ".go":
		return goComments(src), true
	case ext == ".proto" || ext == ".ts" || ext == ".tsx":
		return lineComments(src, "//"), true
	case hashFiles[ext] || base == "Makefile" || strings.Contains(base, "Dockerfile"):
		return lineComments(src, "#"), true
	}
	return nil, false
}

func goComments(src []byte) []span {
	var out []span
	fset := token.NewFileSet()
	f := fset.AddFile("", fset.Base(), len(src))
	var s scanner.Scanner
	s.Init(f, src, nil, scanner.ScanComments)
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			return out
		}
		if tok == token.COMMENT && !strings.HasPrefix(lit, "//go:") && !strings.HasPrefix(lit, "//nolint") {
			off := f.Offset(pos)
			out = append(out, span{off, off + len(lit)})
		}
	}
}

// lineComments finds marker at the start of a line or after a space, to the
// end of the line. A marker inside a quoted string is taken for a comment
// too, which only matters when the string also holds a row number or a date.
func lineComments(src []byte, marker string) []span {
	var out []span
	off := 0
	for _, line := range bytes.SplitAfter(src, []byte("\n")) {
		text := strings.TrimRight(string(line), "\r\n")
		for i := 0; i+len(marker) <= len(text); i++ {
			if text[i:i+len(marker)] != marker || (i > 0 && text[i-1] != ' ' && text[i-1] != '\t') {
				continue
			}
			if off != 0 || i != 0 || !strings.HasPrefix(text, "#!") {
				out = append(out, span{off + i, off + len(text)})
			}
			break
		}
		off += len(line)
	}
	return out
}

// strip removes the row references of one comment that are a list item in
// parentheses or a label at its start. What is left is for a person.
func strip(c string) string {
	orig := c
	c = group.ReplaceAllStringFunc(c, func(g string) string {
		if !rowRef.MatchString(g) {
			return g
		}
		var keep []string
		for _, item := range strings.Split(g[1:len(g)-1], ", ") {
			if !rowItem.MatchString(strings.TrimSpace(item)) {
				keep = append(keep, item)
			}
		}
		if len(keep) == 0 {
			return "\x00"
		}
		return "(" + strings.Join(keep, ", ") + ")"
	})
	c = strings.ReplaceAll(strings.ReplaceAll(c, " \x00", ""), "\x00", "")
	for _, marker := range []string{"//", "#"} {
		rest, ok := strings.CutPrefix(c, marker)
		if !ok {
			continue
		}
		if m := lead.FindStringSubmatch(rest); m != nil {
			body := rest[len(m[0]):]
			r, n := utf8.DecodeRuneInString(body)
			return marker + m[1] + string(unicode.ToUpper(r)) + body[n:]
		}
		t := strings.TrimSpace(rest)
		if t == "" || t == "." {
			return marker
		}
		// The reference was the subject ("(B1): text" would leave ": text"),
		// which only a person can reword.
		if c != orig && strings.ContainsRune(":,;.", rune(t[0])) {
			return orig
		}
		break
	}
	return c
}

func tracked() ([]string, error) {
	out, err := exec.Command("git", "ls-files", "-z").Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files: %w", err)
	}
	return strings.Split(strings.TrimRight(string(out), "\x00"), "\x00"), nil
}

func skip(path string) bool {
	for _, s := range skipped {
		if strings.HasPrefix(path, strings.TrimPrefix(s, "/")) || strings.Contains(path, s) {
			return true
		}
	}
	return strings.HasSuffix(path, "_pb2.py") || strings.HasSuffix(path, "_pb2_grpc.py") ||
		strings.HasSuffix(path, ".pb.go") || strings.Contains(path, "zz_generated")
}

// check returns the findings of one file and, with fix, its new content.
func check(path string, src []byte, fix bool) (found []string, out []byte) {
	spans, ok := comments(path, src)
	if !ok {
		return nil, src
	}
	var b bytes.Buffer
	last := 0
	for _, sp := range spans {
		c := string(src[sp.start:sp.end])
		b.Write(src[last:sp.start])
		last = sp.end
		if fix {
			was := c
			c = strip(c)
			if (c == "//" || c == "#") && was != c {
				if !dropLine(&b, src, &last, strings.HasSuffix(was, ".")) {
					b.Truncate(len(bytes.TrimRight(b.Bytes(), " \t")))
				}
				continue
			}
		}
		b.WriteString(c)
		for i, line := range strings.Split(c, "\n") {
			what := ""
			switch {
			case rowRef.MatchString(line):
				what = "backlog row number"
			case datedFiles[filepath.Ext(path)] && dated.MatchString(line):
				what = "date"
			default:
				continue
			}
			n := 1 + bytes.Count(src[:sp.start], []byte("\n")) + i
			found = append(found, fmt.Sprintf("%s:%d: %s in a comment: %s", path, n, what, strings.TrimSpace(line)))
		}
	}
	b.Write(src[last:])
	return found, b.Bytes()
}

// dropLine removes a comment line that held nothing but references: the
// indentation already written and the line break after it. The sentence the
// line ended is closed on the line before. It reports false, and changes
// nothing, when code precedes the comment on its line.
func dropLine(b *bytes.Buffer, src []byte, last *int, stop bool) bool {
	out := b.Bytes()
	start := bytes.LastIndexByte(out, '\n') + 1
	if strings.TrimSpace(string(out[start:])) != "" {
		return false
	}
	b.Truncate(start)
	if prev := strings.TrimRight(string(out[:start]), "\n"); stop && start > 0 && prev != "" && !strings.ContainsRune(".:;,!?", rune(prev[len(prev)-1])) {
		b.Truncate(len(prev))
		b.WriteString(".\n")
	}
	if *last < len(src) && src[*last] == '\n' {
		*last++
	}
	return true
}

func main() {
	fix := flag.Bool("fix", false, "remove row numbers in parentheses and at the start of a comment")
	flag.Parse()
	files, err := tracked()
	if err != nil {
		fmt.Fprintln(os.Stderr, "commentlint:", err)
		os.Exit(2)
	}
	total := 0
	for _, path := range files {
		if skip(path) {
			continue
		}
		src, err := os.ReadFile(path)
		if err != nil {
			continue // deleted in the working tree
		}
		found, out := check(path, src, *fix)
		if *fix && !bytes.Equal(out, src) {
			if err := os.WriteFile(path, out, 0o644); err != nil { //nolint:gosec // rewrites a tracked source file in place
				fmt.Fprintln(os.Stderr, "commentlint:", err)
				os.Exit(2)
			}
		}
		for _, f := range found {
			fmt.Println(f)
		}
		total += len(found)
	}
	if total > 0 {
		fmt.Fprintf(os.Stderr, "commentlint: %d comment(s) carry history; say why the code is so, and leave when and for which row to git and docs/backlog.md\n", total)
		os.Exit(1)
	}
}
