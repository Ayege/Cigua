// Package gitrev reads a git repository as it was at a revision: single
// files for the gate's own inputs, and a folder extracted to disk for a scan
// of the tree before a change. It runs the git program and does not touch the
// repository's working tree, index or configuration.
package gitrev

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
)

// Repo is a git repository named by its top folder.
type Repo struct {
	// Top is the repository's top folder with symbolic links resolved.
	Top string
}

// Open finds the repository that holds dir.
func Open(ctx context.Context, dir string) (*Repo, error) {
	out, err := run(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("not inside a git repository (--new-since and --inputs-from need one): %w", err)
	}
	top := strings.TrimSpace(string(out))
	if real, err := filepath.EvalSymlinks(top); err == nil {
		top = real
	}
	return &Repo{Top: top}, nil
}

// Place is where the scanned path p lies under the top of the git repository
// that holds it (of the outermost one, for a submodule): the folder of p, or p
// itself when it is a folder, relative to the top with forward slashes, and ""
// at the top. ok is false when p is not
// inside a git work tree, or git cannot say, and the caller then names files
// relative to the path as before.
//
// A folder in which git fails does not end the search: the folders above it
// are asked in turn. The change under review can lay out a scanned folder as
// a bare repository (HEAD, objects/, refs/), where git refuses to run; were
// that taken for "outside a repository", the files below it would be named
// relative to it, and a file at services/a/services/b/m.pkl would take the
// name, and the exception, of services/b/m.pkl.
func Place(ctx context.Context, p string) (prefix string, ok bool) {
	dir := p
	if st, err := os.Stat(p); err != nil {
		return "", false
	} else if !st.IsDir() {
		dir = filepath.Dir(p)
	}
	at, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	for {
		if repo, err := Open(ctx, at); err == nil {
			if rel, inside := repo.superproject(ctx).Rel(dir); inside {
				if rel == "." {
					rel = ""
				}
				return rel, true
			}
		}
		up := filepath.Dir(at)
		if up == at {
			return "", false
		}
		at = up
	}
}

// superproject is the outermost repository that holds r as a submodule, or r
// when it is none. Two submodules scanned as two roots would otherwise name
// their files from their own tops, and libs/a/x.pkl and libs/b/x.pkl would
// both be x.pkl.
func (r *Repo) superproject(ctx context.Context) *Repo {
	for range 40 {
		out, err := run(ctx, r.Top, "rev-parse", "--show-superproject-working-tree")
		top := strings.TrimSpace(string(out))
		if err != nil || top == "" {
			break
		}
		if real, err := filepath.EvalSymlinks(top); err == nil {
			top = real
		}
		r = &Repo{Top: top}
	}
	return r
}

// Resolve returns the full hash of the commit rev names. A rev that git
// would read as an option, that is not a commit, or whose name git finds
// more than once (a tag main beside the branch main, where git takes the tag)
// is refused: whoever can push a tag must not choose the revision that judges
// their change.
func (r *Repo) Resolve(ctx context.Context, rev string) (string, error) {
	if rev == "" || strings.HasPrefix(rev, "-") {
		return "", fmt.Errorf("%q is not a revision", rev)
	}
	cmd := command(ctx, r.Top, "-c", "core.warnAmbiguousRefs=true", "rev-parse", "--verify", "--end-of-options", rev+"^{commit}")
	cmd.Env = append(cmd.Env, "LC_ALL=C")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("revision %q is not a commit of this repository (a shallow clone has only what was fetched: git fetch --no-tags --depth=1 origin %s)", rev, rev)
	}
	if strings.Contains(errb.String(), "ambiguous") {
		return "", fmt.Errorf("revision %q names more than one ref (%s); give the full ref name, such as refs/heads/%[1]s or refs/remotes/origin/%[1]s, or a commit hash", rev, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// Rel is p relative to the repository's top folder with forward slashes ("."
// for the top itself), and whether p is inside the repository. Below the top
// folder p is taken as written, as git takes a path at a revision: a symbolic
// link in the working tree belongs to the change under review, so it must not
// move a gate input to another file of the revision, or out of the repository
// to a file read from disk. Links above the top folder (/tmp on macOS) are
// resolved, and so is a path outside the repository that a link outside it
// points into it.
func (r *Repo) Rel(p string) (string, bool) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", false
	}
	var folders []string
	for d := abs; ; d = filepath.Dir(d) {
		folders = append(folders, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	// The shallowest folder of p that is the top folder.
	for i := len(folders) - 1; i >= 0; i-- {
		if real, err := filepath.EvalSymlinks(folders[i]); err == nil && real == r.Top {
			return below(folders[i], abs)
		}
	}
	if real, err := evalExisting(abs); err == nil {
		abs = real
	}
	return below(r.Top, abs)
}

// below is p relative to top with forward slashes, and whether p is under
// top.
func below(top, p string) (string, bool) {
	rel, err := filepath.Rel(top, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

// evalExisting resolves symbolic links in the longest part of p that exists,
// so a path that does not exist yet still gets the real folder in front of it.
func evalExisting(p string) (string, error) {
	rest := ""
	for {
		real, err := filepath.EvalSymlinks(p)
		if err == nil {
			return filepath.Join(real, rest), nil
		}
		parent := filepath.Dir(p)
		if parent == p {
			return "", err
		}
		rest, p = filepath.Join(filepath.Base(p), rest), parent
	}
}

// Follow resolves the symbolic links that commit has on the way to rel, as
// a checkout of commit would have them, and says where rel leads: a path
// from the top folder, or, when a link of commit points out of the
// repository, inside is false and to is that place on disk. Links of the
// working tree play no part (Rel): they are the change's, and commit is what
// judges it. A path that commit does not have is returned as it is.
func (r *Repo) Follow(ctx context.Context, commit, rel string) (to string, inside bool, err error) {
	if rel == "." {
		return rel, true, nil
	}
	done, parts := "", strings.Split(rel, "/")
	for hops := 0; len(parts) > 0; {
		next := path.Join(done, parts[0])
		mode, oid, err := r.entry(ctx, commit, next)
		if err != nil {
			return "", false, err
		}
		if mode != "120000" {
			done, parts = next, parts[1:]
			continue
		}
		if hops++; hops > 40 {
			return "", false, fmt.Errorf("%s: more than 40 symbolic links at the revision", rel)
		}
		target, err := run(ctx, r.Top, "cat-file", "blob", oid)
		if err != nil {
			return "", false, err
		}
		t := filepath.ToSlash(string(target))
		if !path.IsAbs(t) {
			t = path.Join(filepath.ToSlash(r.Top), path.Dir(next), t)
		}
		full := filepath.FromSlash(path.Join(append([]string{t}, parts[1:]...)...))
		again, in := below(r.Top, full)
		if !in {
			return full, false, nil
		}
		if again == "." {
			return again, true, nil
		}
		done, parts = "", strings.Split(again, "/")
	}
	return done, true, nil
}

// entry is the mode and object of the tree entry p at commit, both empty
// when commit has no such entry.
func (r *Repo) entry(ctx context.Context, commit, p string) (mode, oid string, err error) {
	out, err := run(ctx, r.Top, "ls-tree", "-z", "--full-tree", commit, "--", p)
	if err != nil {
		return "", "", err
	}
	line, _, _ := strings.Cut(string(out), "\x00")
	meta, name, ok := strings.Cut(line, "\t")
	if f := strings.Fields(meta); ok && name == p && len(f) == 3 {
		return f[0], f[2], nil
	}
	return "", "", nil
}

// Show returns the file rel (a path from the top folder) as commit has it,
// without the working tree's version, filters or text conversion. found is
// false when the commit has no such file.
func (r *Repo) Show(ctx context.Context, commit, rel string) (data []byte, found bool, err error) {
	if !r.has(ctx, commit, rel, "blob") {
		return nil, false, nil
	}
	out, err := run(ctx, r.Top, "cat-file", "blob", commit+":"+rel)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

func (r *Repo) has(ctx context.Context, commit, rel, kind string) bool {
	spec := commit + ":" + rel
	if rel == "." {
		spec = commit + "^{tree}"
	}
	out, err := run(ctx, r.Top, "cat-file", "-t", spec)
	return err == nil && (kind == "" || strings.TrimSpace(string(out)) == kind)
}

// Extract writes the folder or file rel as commit has it under dest, at the
// same relative path, and reports whether the commit had it. Only files and
// folders are written: a link in the tree could point out of dest, and
// nothing a scan of the tree before a change needs is lost by leaving it out.
func (r *Repo) Extract(ctx context.Context, commit, rel, dest string) (bool, error) {
	if !r.has(ctx, commit, rel, "") {
		return false, nil
	}
	// An attribute file at the revision can leave a path out of an archive
	// (export-ignore): then its findings are new, which is the safe side.
	cmd := command(ctx, r.Top, "archive", "--format=tar", commit, "--", rel)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return false, err
	}
	if err := cmd.Start(); err != nil {
		return false, err
	}
	// The archive is read as it is written: a model folder is not held in memory.
	werr := untar(stdout, dest)
	_, _ = io.Copy(io.Discard, stdout)
	if err := cmd.Wait(); err != nil {
		return false, fmt.Errorf("git archive: %w: %s", err, strings.TrimSpace(errb.String()))
	}
	return werr == nil, werr
}

func untar(r io.Reader, dest string) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("git archive: %w", err)
		}
		name := path.Clean(h.Name)
		if name == "." || path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
			continue
		}
		target := filepath.Join(dest, filepath.FromSlash(name))
		switch h.Typeflag {
		case tar.TypeDir:
			err = os.MkdirAll(target, 0o700)
		case tar.TypeReg:
			err = writeFile(target, tr)
		}
		if err != nil {
			return err
		}
	}
}

func writeFile(target string, r io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func command(ctx context.Context, dir string, args ...string) *exec.Cmd {
	// A folder of the change under review laid out as a bare repository is
	// never taken for one, so git reads no configuration from it.
	cmd := exec.CommandContext(ctx, "git", append([]string{"-c", "safe.bareRepository=explicit", "-C", dir}, args...)...) // #nosec G204 -- fixed program; revisions are checked by Resolve before they reach it
	// Prompts are off and the repository is not locked for optional work, so
	// a scan never waits on, or writes to, the repository.
	// Paths are literal, so a folder called ":(exclude)x" or "[ab]" is that
	// folder and not a pattern.
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_LITERAL_PATHSPECS=1")
	return cmd
}

// run runs git in dir and returns what it wrote.
func run(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := command(ctx, dir, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}
