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
		return nil, fmt.Errorf("not inside a git repository (--new-since needs one): %w", err)
	}
	top := strings.TrimSpace(string(out))
	if real, err := filepath.EvalSymlinks(top); err == nil {
		top = real
	}
	return &Repo{Top: top}, nil
}

// Resolve returns the full hash of the commit rev names. A rev that git
// would read as an option, or that is not a commit, is refused.
func (r *Repo) Resolve(ctx context.Context, rev string) (string, error) {
	if rev == "" || strings.HasPrefix(rev, "-") {
		return "", fmt.Errorf("%q is not a revision", rev)
	}
	out, err := run(ctx, r.Top, "rev-parse", "--verify", "--quiet", "--end-of-options", rev+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("revision %q is not a commit of this repository (a shallow clone has only what was fetched: git fetch --no-tags --depth=1 origin %s)", rev, rev)
	}
	return strings.TrimSpace(string(out)), nil
}

// Rel is p relative to the repository's top folder with forward slashes ("."
// for the top itself), and whether p is inside the repository. A path that
// leaves it, also through a symbolic link, is outside.
func (r *Repo) Rel(p string) (string, bool) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", false
	}
	if real, err := evalExisting(abs); err == nil {
		abs = real
	}
	rel, err := filepath.Rel(r.Top, abs)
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
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...) // #nosec G204 -- fixed program; revisions are checked by Resolve before they reach it
	// Prompts are off and the repository is not locked for optional work, so
	// a scan never waits on, or writes to, the repository.
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0")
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
