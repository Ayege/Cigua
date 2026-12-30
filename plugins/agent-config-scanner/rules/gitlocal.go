package rules

import (
	"bytes"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// maxGitIndex is the largest index of git that is read.
const maxGitIndex = 64 << 20

// keptOutOfGit reports whether git leaves the file at p out for certain: a
// .gitignore of its repository names it and the index does not hold it. Where
// either is in doubt (an index in a form not read here, a pattern that takes a
// name back) it is false, so a file is never called local on a guess. It says
// nothing about the history, which may hold an earlier copy.
func keptOutOfGit(p string) bool {
	abs, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	var dirs []string // from the directory of the file up to the top of the repository
	top := filepath.Dir(abs)
	for {
		dirs = append(dirs, top)
		if _, err := os.Lstat(filepath.Join(top, gitDir)); err == nil {
			break
		}
		up := filepath.Dir(top)
		if up == top {
			return false
		}
		top = up
	}
	r, err := filepath.Rel(top, abs)
	if err != nil {
		return false
	}
	return !maybeInIndex(filepath.Join(top, gitDir), filepath.ToSlash(r)) && ignoredByName(dirs, filepath.Base(abs))
}

// maybeInIndex reports whether the index of the repository holds the path, or
// may hold it. A repository to which nothing was added has no index.
func maybeInIndex(git, name string) bool {
	info, err := os.Stat(git)
	if err != nil || !info.IsDir() { // a worktree or a submodule keeps its index elsewhere
		return true
	}
	if shared, _ := filepath.Glob(filepath.Join(git, "sharedindex.*")); len(shared) > 0 {
		return true // the index is in two files
	}
	index := filepath.Join(git, "index")
	info, err = os.Stat(index)
	if os.IsNotExist(err) {
		return false
	}
	if err != nil || info.Size() > maxGitIndex {
		return true
	}
	b, err := os.ReadFile(index) // #nosec G304 -- the index of the repository being scanned
	if err != nil || len(b) < 12 || string(b[:4]) != "DIRC" || (b[7] != 2 && b[7] != 3) {
		return true // version 4 cuts the names that entries share
	}
	return bytes.Contains(bytes.ToLower(b), append([]byte(strings.ToLower(name)), 0))
}

// ignoredByName reports whether a .gitignore in one of dirs has a pattern of a
// file name that matches base, and none has a pattern that may take it back.
// dirs[0] is the directory of the file.
func ignoredByName(dirs []string, base string) bool {
	found := false
	for i, d := range dirs {
		b, err := os.ReadFile(filepath.Join(d, ".gitignore")) // #nosec G304 -- a file of the repository being scanned
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimRight(l, " \t\r")
			switch {
			case l == "" || l[0] == '#':
				continue
			case l[0] == '!':
				if strings.ContainsAny(l, "*?[\\") || strings.Contains(l, "env") {
					return false
				}
				continue
			}
			l = strings.TrimPrefix(l, "**/")
			if i == 0 {
				l = strings.TrimPrefix(l, "/")
			}
			if strings.ContainsAny(l, "/[\\") {
				continue
			}
			if ok, err := path.Match(l, base); err == nil && ok {
				found = true
			}
		}
	}
	return found
}

// claudeKeeps reports the folders in which Claude Code keeps the skills it
// removed and the copies it replaced, in the home of the user: none of them is
// a skill that an agent loads. The same names in a repository are read.
func claudeKeeps(dir string) bool {
	name := filepath.Base(dir)
	if name != ".trash" && name != ".staging" {
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	skills := filepath.Join(home, ".claude", "skills")
	if name == ".trash" {
		return abs == filepath.Join(skills, name)
	}
	return filepath.Dir(filepath.Dir(abs)) == filepath.Join(skills, "synced")
}
